"""What the alert store does by itself: merged alerts, what goes with a dismissal, Low alerts that close after a
while, reports that are no reminders."""
import json
import time
from datetime import datetime, timedelta, timezone

import pytest

from radar import chains, correlation
from radar import quiet as quiet_rules
from radar.alerts import MERGED_KEY_FIELD, AlertCenter, _switched_off
from radar.plugin_api import Finding, Severity
from radar.quiet import Quiet
from radar.store import Store
from earlier_version import earlier_version  # noqa: F401  (the release before, run side by side)

NOW = datetime.now(timezone.utc)
ANNA, BEN = "anna@contoso.com", "ben@contoso.com"


def finding(key, rule, score, days_ago=1.0, user=ANNA, **kw):
    sev = Severity.HIGH if score >= 70 else Severity.MEDIUM if score >= 45 else Severity.LOW if score >= 25 else Severity.INFO
    kw.setdefault("fields", {"User": user})
    return Finding(key=key, rule_id=rule, severity=sev, score=score, title=f"{rule} {user}",
                   occurred_at=NOW - timedelta(days=days_ago), **kw)


def center(*findings):
    ac = AlertCenter(Store(":memory:"))
    ac.ingest("signin_threats", list(findings))
    return ac


def by_key(ac):
    return {a.key: a for a in ac.recent()}


def old_chain(ac, *steps):
    """An attack-chain alert as an earlier version stored it: its steps as evidence rows, ``_key`` the alert behind each."""
    rows = [{"Time": "", "Stage": "", "Step": k, "Score": "", "Reminder": "active", "_key": k} for k in steps]
    ac.ingest(chains.CHAIN_PLUGIN, [Finding(key=f"chain|{ANNA}", rule_id="attack_chain", severity=Severity.HIGH, score=80,
                                            title=f"Possible attack chain: {ANNA}", occurred_at=NOW - timedelta(days=3),
                                            subjects=[ANNA], fields={"Account": ANNA}, evidence=rows)])
    return next(a for a in ac.active() if a.plugin_id == chains.CHAIN_PLUGIN)


def test_a_finding_that_takes_the_place_of_others_closes_their_reminders():
    ac = center(finding("one", "distributed_attack", 50), finding("two", "distributed_attack", 50, user=BEN))
    both = finding("both", "distributed_attack", 50, fields={"Accounts": f"{ANNA}, {BEN}"}, subjects=[ANNA, BEN],
                   supersedes=["one", "two", "never-existed"])
    assert [a.key for a in ac.ingest("signin_threats", [both])] == ["both"]
    alerts = by_key(ac)
    assert [alerts[k].status for k in ("one", "two", "both")] == ["muted", "muted", "active"]
    assert alerts["one"].fields["Merged into"] == both.title


def test_an_alert_about_several_accounts_is_not_answered_by_what_was_done_about_one():
    ac = center(finding("both", "distributed_attack", 50, fields={"Accounts": f"{ANNA}, {BEN}"}, subjects=[ANNA, BEN]),
                finding("one", "distributed_attack", 50))
    off = Finding(key="off", rule_id="guest_invites", severity=Severity.INFO, score=0, title=f"Account disabled: {ANNA}",
                  occurred_at=NOW, fields={"Account": ANNA, "Initiated by": "admin@contoso.com"}, signal="account_disabled")
    ac.ingest("directory_audit", [off])
    alerts = by_key(ac)
    assert alerts["both"].score == 50 and "Response" not in alerts["both"].fields
    assert alerts["one"].score == 30 and "Account disabled" in alerts["one"].fields["Response"]


def test_dismissing_offers_what_goes_with_it():
    # (an attack-chain alert of an earlier version the user put back among the reminders)
    ac = center(finding("dpa", "distributed_attack", 50, 3), finding("pw", "password_not_completed", 40, 2),
                finding("mfa", "mfa_change", 30, 1), finding("other", "legacy_auth", 40, 1, user=BEN))
    chain = old_chain(ac, "dpa", "pw", "mfa")
    alerts = by_key(ac)
    assert {a.key for a in ac.companions([chain.id])} == {"dpa", "pw", "mfa"}          # a chain: its open steps
    assert ac.companions([alerts["dpa"].id]) == []                                     # one step of three: nothing
    assert [a.id for a in ac.companions([alerts[k].id for k in ("dpa", "pw", "mfa")])] == [chain.id]   # its last steps
    assert ac.companions([alerts["other"].id]) == []
    ac.dismiss([alerts["dpa"].id, alerts["pw"].id])
    assert [a.id for a in ac.companions([alerts["mfa"].id])] == [chain.id]             # the last open step


def test_low_alerts_that_were_seen_close_by_themselves_after_a_while():
    ac = AlertCenter(Store(":memory:"))
    old = NOW - timedelta(days=10)
    ac.ingest("signin_threats", [finding("low", "new_country", 30), finding("unseen", "new_country", 30, user=BEN),
                                 finding("medium", "risky_signin", 50)], now=old)
    alerts = by_key(ac)
    ac.mark_seen([alerts["low"].id, alerts["medium"].id])
    assert ac.close_stale(7, NOW - timedelta(days=5)) == 0        # not long enough yet
    assert ac.close_stale(7, NOW) == 1
    alerts = by_key(ac)
    assert alerts["low"].status == "dismissed" and "unchanged for 7 days" in alerts["low"].fields["Closed"]
    assert alerts["unseen"].status == "active" and alerts["medium"].status == "active"
    ac.ingest("signin_threats", [finding("day", "new_country", 30, user="carl@contoso.com")], now=NOW - timedelta(days=2))
    ac.mark_seen([by_key(ac)["day"].id])
    assert ac.close_stale(1, NOW) == 1 and by_key(ac)["day"].fields["Closed"].endswith("unchanged for 1 day")


def test_a_report_is_kept_but_is_no_reminder():
    ac = center(finding("report|w1", "mfa_exposure_report", 35))
    assert by_key(ac)["report|w1"].status == "active"            # stored by an earlier version as a reminder
    assert ac.to_signal("mfa_exposure_report", correlation.REPORT_SIGNAL) == 1
    assert by_key(ac)["report|w1"].status == "muted"
    assert ac.ingest("signin_threats", [finding("report|w2", "mfa_exposure_report", 55, signal=correlation.REPORT_SIGNAL)]) == []
    assert by_key(ac)["report|w2"].status == "muted" and ac.count_active() == 0


def test_a_finding_that_was_a_signal_and_is_an_alert_now_is_stored_as_an_alert():
    # the other way round: a consent stored as context (an admin's routine work), then read as an alert of its own (it
    # grants more): an alert like any other - not a signal its partners hold up, so it does not leave the reminders
    # when the alert beside it is dismissed, and it carries no line of a partner it no longer needs
    ac = center(finding("crm", "risky_signin", 50, fields={"Account": ANNA}, subjects=[ANNA]))
    consent = dict(rule="consent_grant", fields={"Initiated by": ANNA, "App": "Contoso CRM"}, subjects=[ANNA],
                   days_ago=0.5)
    ac.ingest("directory_audit", [finding("consent", score=30, signal="app_consent", **consent)])
    held = by_key(ac)["consent"]
    assert (held.status, held.signal, "Correlated with" in held.fields) == ("active", "app_consent", True)
    ac.ingest("directory_audit", [finding("consent", score=55, **consent)])
    ac.dismiss([by_key(ac)["crm"].id])
    ac.ingest("directory_audit", [finding("consent", score=55, **consent)])
    alert = by_key(ac)["consent"]
    assert (alert.status, alert.signal) == ("active", "")
    assert "Correlated with" not in alert.fields
    assert not any(str(t).startswith(correlation.REASON_PREFIXES) for _p, t in alert.factors)


CONSENT = dict(fields={"Initiated by": ANNA, "App": "Contoso CRM"}, subjects=[ANNA], days_ago=0.5)


def consent(score, **kw):
    """Anna's consent to Contoso CRM, as the audit check reads it - context (``signal``) or an alert of its own."""
    return finding("consent", "consent_grant", score, **{**CONSENT, **kw})


def invite(score, **kw):
    """A guest Anna invited: context until an alert about her is open beside it (radar.correlation)."""
    return finding("invite", "guest_invites", score, fields={"Invited by": ANNA}, subjects=[ANNA], days_ago=0.4, **kw)


def disabled(who=ANNA):
    """Her account disabled by an administrator now: a response to the alerts about her."""
    return Finding(key=f"off|{who}", rule_id="account_changes", severity=Severity.INFO, score=0,
                   title=f"Account disabled: {who}", occurred_at=NOW, subjects=[who],
                   fields={"User": who, "Initiated by": "admin@contoso.com"}, signal="account_disabled")


def test_context_that_is_an_alert_now_is_announced_once_and_is_an_alert_in_every_respect():
    ac = AlertCenter(Store(":memory:"))
    assert ac.ingest("directory_audit", [consent(30, signal="app_consent")], now=NOW) == []
    assert by_key(ac)["consent"].status == "muted"                       # context: nobody was shown it
    later = NOW + timedelta(minutes=10)
    assert [a.key for a in ac.ingest("directory_audit", [consent(55)], now=later)] == ["consent"]
    alert = by_key(ac)["consent"]
    assert (alert.status, alert.signal, alert.changed_at) == ("active", "", later)
    assert ac.ingest("directory_audit", [consent(55)], now=later + timedelta(minutes=10)) == []   # once
    # a partner for a signal about her (an open alert of at least Medium) ...
    ac.ingest("directory_audit", [invite(35, signal="guest_invite")], now=later + timedelta(minutes=20))
    guest = by_key(ac)["invite"]
    assert guest.status == "active" and alert.title in guest.fields.get("Correlated with", "")
    # ... and so it stays when RADAR starts again
    again = AlertCenter(ac._store)
    again.relink_responses()
    again.correlate_all()
    alert = by_key(again)["consent"]
    assert (alert.status, alert.signal) == ("active", "") and by_key(again)["invite"].status == "active"


def test_context_that_is_an_alert_now_is_answered_by_what_was_done_about_the_account():
    # (a check a response answers - the store does not ask which check made the context)
    risky = dict(subjects=[ANNA], days_ago=0.5)
    ac = AlertCenter(Store(":memory:"))
    ac.ingest("signin_threats", [finding("risky", "risky_signin", 30, signal=correlation.REPORT_SIGNAL, **risky)])
    assert [a.key for a in ac.ingest("signin_threats", [finding("risky", "risky_signin", 55, **risky)])] == ["risky"]
    ac.ingest("directory_audit", [disabled()])
    alert = by_key(ac)["risky"]
    assert "Account disabled" in alert.fields.get("Response", "") and alert.score == 35
    again = AlertCenter(ac._store)                                      # RADAR starts again
    again.relink_responses()
    again.correlate_all()
    alert = by_key(again)["risky"]
    assert (alert.status, alert.signal, alert.score) == ("active", "", 35)
    assert "Account disabled" in alert.fields.get("Response", "")


def test_context_held_up_by_a_partner_that_is_an_alert_now_is_announced_only_when_worse():
    ac = center(finding("dpa", "distributed_attack", 50, fields={"Account": ANNA}, subjects=[ANNA]))
    ac.ingest("directory_audit", [invite(35, signal="guest_invite")])
    held = by_key(ac)["invite"]
    assert (held.status, held.signal, int(held.severity)) == ("active", "guest_invite", int(Severity.MEDIUM))
    assert "Correlated with" in held.fields
    ac.mark_seen([held.id])
    # read as an alert of its own, rated as its rule rated it before: an alert now - nothing to tell (the level it was
    # shown at came from its partner)
    assert ac.ingest("directory_audit", [invite(35)]) == []
    alert = by_key(ac)["invite"]
    assert (alert.status, alert.signal, alert.seen) == ("active", "", True)
    assert "Correlated with" not in alert.fields
    assert not any(str(t).startswith(correlation.REASON_PREFIXES) for _p, t in alert.factors)
    # its partner gone (removed from the history): it does not leave the reminders - it is no context any more
    ac._store.execute("DELETE FROM alerts WHERE key='dpa'")
    again = AlertCenter(ac._store)
    again.correlate_all()
    assert by_key(again)["invite"].status == "active"
    # rated worse by its own rule: told
    assert [a.key for a in again.ingest("directory_audit", [invite(75)])] == ["invite"]


def test_context_read_as_a_lower_alert_keeps_no_line_of_its_partner():
    # read lower than it was stored (its explanation stays): what a partner made of it goes all the same
    ac = center(finding("dpa", "distributed_attack", 50, fields={"Account": ANNA}, subjects=[ANNA]))
    ac.ingest("directory_audit", [invite(35, signal="guest_invite")])
    assert "Correlated with" in by_key(ac)["invite"].fields and by_key(ac)["invite"].score == 50
    ac.ingest("directory_audit", [invite(25)])
    alert = by_key(ac)["invite"]
    assert alert.signal == "" and "Correlated with" not in alert.fields
    assert not any(str(t).startswith(correlation.REASON_PREFIXES) for _p, t in alert.factors)
    assert alert.score == 35 and int(alert.severity) == int(Severity.LOW)


def test_context_that_is_an_alert_now_is_covered_by_a_switch_off_entry():
    entry = Quiet("consent_grant", ANNA, NOW + timedelta(days=30), int(Severity.HIGH), NOW - timedelta(days=1))
    ac = AlertCenter(Store(":memory:"))
    ac.ingest("directory_audit", [consent(30, signal="app_consent")], now=NOW, quiet=[entry])
    assert ac.ingest("directory_audit", [consent(55)], now=NOW + timedelta(minutes=10), quiet=[entry]) == []
    alert = by_key(ac)["consent"]
    assert (alert.status, alert.signal) == ("muted", "") and quiet_rules.NOTE_FIELD in alert.fields
    row = ac._store.query_one("SELECT * FROM alerts WHERE key='consent'")
    assert _switched_off(row, [entry], NOW + timedelta(minutes=10))


def test_purging_a_long_line_of_merged_alerts_takes_time_linear_in_its_length():
    # each alert merged into the next, the newest - dismissed, the only one still young - at the end: the newest keeps
    # every one it is in, and finding that out walks the line once
    def took(n):
        ac = AlertCenter(Store(":memory:"))
        young, old = NOW.isoformat(), (NOW - timedelta(days=200)).isoformat()
        ac._store.execute_many(
            "INSERT INTO alerts(key, plugin_id, rule_id, severity, title, fields, evidence, first_seen, last_seen, status,"
            " score, factors, subjects) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            [(f"p{i:05d}", "signin_threats", "password_spray", int(Severity.MEDIUM), f"password_spray (p{i:05d})",
              json.dumps({"User": ANNA, **({"Merged into": f"password_spray (p{i + 1:05d})", MERGED_KEY_FIELD: f"p{i + 1:05d}"}
                                          if i + 1 < n else {})}),
              "[]", old, young if i == 0 else old, "muted" if i + 1 < n else "dismissed", 50, "[]", json.dumps([ANNA]))
             for i in range(n)])
        began = time.perf_counter()
        assert ac.purge(90, now=NOW) == 0
        return time.perf_counter() - began

    small, large = min(took(1000) for _ in range(2)), took(4000)
    assert large < 8 * small + 0.1, (small, large)                # (four times as long: about four times the time)


# ------------------------------------------------------------------ "unchanged": since it last changed, not last found
def scanned_daily(ac, first, days, make, hours=(6, 12, 18)):
    """A scan a few times a day for ``days`` days after ``first`` - each reads ``make(day)`` (a scan reads what lies
    before its bookmark again: the same entry is found again and again)."""
    for day in range(days):
        for hour in hours:
            ac.ingest("signin_threats", [make(day)], now=first + timedelta(days=day, hours=hour))


def low(score=30, rows=1, title="", **kw):
    """A Low alert of Anna's, its finding as a scan reads it (``rows``: the sign-ins it holds)."""
    f = finding("low", "new_country", score, days_ago=40, evidence=[
        {"Time": f"2026-10-0{i + 1} 10:00", "User": ANNA, "Sign-in ID": f"s{i}"} for i in range(rows)], **kw)
    f.title = title or f.title
    return f


def test_a_low_alert_found_again_unchanged_closes_the_days_set_after_it_last_changed():
    ac = AlertCenter(Store(":memory:"))
    first = NOW - timedelta(days=30)
    ac.ingest("signin_threats", [low()], now=first)
    ac.mark_seen([by_key(ac)["low"].id])
    scanned_daily(ac, first, 7, lambda _day: low())                  # found again, as it was, until the 7th day
    assert ac.close_stale(7, first + timedelta(days=7, minutes=-1)) == 0
    assert ac.close_stale(7, first + timedelta(days=7, minutes=1)) == 1


def test_a_low_alert_that_changed_on_the_third_day_closes_on_the_tenth():
    ac = AlertCenter(Store(":memory:"))
    first = NOW - timedelta(days=30)
    ac.ingest("signin_threats", [low()], now=first)
    ac.mark_seen([by_key(ac)["low"].id])
    scanned_daily(ac, first, 3, lambda _day: low())
    ac.ingest("signin_threats", [low(rows=2)], now=first + timedelta(days=3))     # one more sign-in: it changed
    scanned_daily(ac, first + timedelta(days=3), 7, lambda _day: low(rows=2))     # ... and is found again, as it is
    assert ac.close_stale(7, first + timedelta(days=10, minutes=-1)) == 0
    assert ac.close_stale(7, first + timedelta(days=10, minutes=1)) == 1


@pytest.mark.parametrize("change", ["score", "title", "summary", "fields", "status"])
def test_what_the_user_would_see_change_counts_as_a_change(change):
    ac = AlertCenter(Store(":memory:"))
    first = NOW - timedelta(days=30)
    ac.ingest("signin_threats", [low()], now=first)
    alert = by_key(ac)["low"]
    ac.mark_seen([alert.id])
    later = first + timedelta(days=3)
    if change == "status":                                          # snoozed for a while, awake again
        ac.snooze([alert.id], 60, now=later)
        ac.wake_due_snoozes(later + timedelta(hours=1))
        later += timedelta(hours=1)
    else:
        made = {"score": lambda: low(32), "title": lambda: low(title="Sign-in from a new country (PT)"),
                "summary": lambda: low(summary="Seen from Uruguay"),
                "fields": lambda: low(fields={"User": ANNA, "Country": "UY"})}[change]()
        ac.ingest("signin_threats", [made], now=later)
    assert by_key(ac)["low"].changed_at == later
    assert ac.close_stale(7, later + timedelta(days=7, minutes=-1)) == 0
    assert ac.close_stale(7, later + timedelta(days=7, minutes=1)) == 1


def test_what_the_user_would_not_see_change_is_no_change():
    # its sign-ins read in another order, the store's own bookkeeping, the user opening it: no change
    ac = AlertCenter(Store(":memory:"))
    first = NOW - timedelta(days=30)
    ac.ingest("signin_threats", [low(rows=3)], now=first)
    ac.mark_seen([by_key(ac)["low"].id])
    turned = low(rows=3)
    turned.evidence = turned.evidence[::-1]
    ac.ingest("signin_threats", [turned], now=first + timedelta(days=2))
    ac.mark_seen([by_key(ac)["low"].id])
    assert by_key(ac)["low"].changed_at == first


def test_an_alert_found_again_is_kept_as_long_as_it_is_found_whenever_it_last_changed():
    # what is removed after the days set is what no scan found for that long - not what did not change
    ac = AlertCenter(Store(":memory:"))
    first = NOW - timedelta(days=200)
    ac.ingest("signin_threats", [low()], now=first)
    ac.dismiss([by_key(ac)["low"].id])
    dismissed = by_key(ac)["low"].changed_at                        # (the user's dismissal: the last change)
    scanned_daily(ac, first, 120, lambda _day: low(), hours=(12,))
    assert by_key(ac)["low"].changed_at == dismissed
    assert ac.purge(90, now=first + timedelta(days=121)) == 0 and "low" in by_key(ac)
    assert ac.purge(90, now=first + timedelta(days=211)) == 1


def test_a_reassessment_still_tells_that_a_scan_stored_a_finding_since_it_read():
    ac = AlertCenter(Store(":memory:"))
    ac.ingest("signin_threats", [low()], now=NOW - timedelta(hours=2))
    as_read = ac.open_as_stored()
    ac.ingest("signin_threats", [low()], now=NOW - timedelta(hours=1))           # found again, as it was
    assert ac.replace_assessment(low(31), as_read=as_read) is not None
    as_read = ac.open_as_stored()
    ac.ingest("signin_threats", [low(40)], now=NOW)                              # a scan rated it anew
    assert ac.replace_assessment(low(35), as_read=as_read) is None and by_key(ac)["low"].score == 40


def test_the_details_say_when_the_alert_last_changed():
    from types import SimpleNamespace

    from radar.ui.details import DetailsWindow

    ac = AlertCenter(Store(":memory:"))
    first = NOW - timedelta(days=5)
    ac.ingest("signin_threats", [low()], now=first)
    ac.ingest("signin_threats", [low(rows=2)], now=first + timedelta(days=1, hours=2))   # changed
    scanned_daily(ac, first + timedelta(days=2), 2, lambda _day: low(rows=2))           # found again, as it is
    alert = by_key(ac)["low"]
    assert alert.last_seen > alert.changed_at == first + timedelta(days=1, hours=2)
    when = DetailsWindow._when(SimpleNamespace(alert=alert))
    assert when.endswith(f"updated {(first + timedelta(days=1, hours=2)).astimezone():%d.%m. %H:%M} "
                         f"{when.rsplit(' ', 1)[-1]}"), when


def test_a_store_of_the_release_before_closes_at_the_first_start_what_that_release_would_have_closed(
        earlier_version, tmp_path):  # noqa: F811
    # The release before counted "unchanged" from when a scan last found the alert: a store it leaves has no time of the
    # last change, and takes when it was last found for it - once. The first start closes what the release before would
    # have, no more; and the release before can still read and write the store afterwards (going back is not supported,
    # but nothing breaks on the column it does not know).
    import shutil

    from earlier_version import same

    db = tmp_path / "radar.db"
    made = """
        ac = AlertCenter(Store(sys.argv[1]))
        for key, days in (("old", 10), ("edge", 7.2), ("young", 3)):
            ac.ingest("signin_threats", [finding(key, 30, rule="new_country", days_ago=days + 1)],
                      now=NOW - timedelta(days=days))
        ac.ingest("signin_threats", [finding("unseen", 30, rule="new_country", days_ago=11)], now=NOW - timedelta(days=10))
        ac.mark_seen([a.id for a in ac.recent() if a.key != "unseen"])
        ac._store.close()
    """
    earlier_version(made, db)
    closes = """
        ac = AlertCenter(Store(sys.argv[1]))
        ac.close_stale(7, NOW)
        print(json.dumps(sorted(a.key for a in ac.recent() if a.status == "dismissed")))
        ac._store.close()
    """
    copy = tmp_path / "copy.db"
    shutil.copy(db, copy)
    was = earlier_version(closes, copy)
    ac = AlertCenter(Store(str(db)))                                # the update
    assert ac.close_stale(7, same.NOW) == len(was)
    assert sorted(a.key for a in ac.recent() if a.status == "dismissed") == was == ["edge", "old"]
    assert all(a.changed_at == a.last_seen for a in ac.recent() if a.status == "active")
    ac._store.close()
    assert earlier_version("""
        ac = AlertCenter(Store(sys.argv[1]))
        ac.ingest("signin_threats", [finding("young", 40, rule="new_country", days_ago=4)], now=NOW)
        ac.close_stale(7, NOW)
        print(json.dumps([a.key for a in ac.recent() if a.status == "active"]))
        ac._store.close()
    """, db) == ["young", "unseen"]
