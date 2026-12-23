import json
from datetime import datetime, timedelta, timezone

import pytest

from radar.alerts import AlertCenter
from radar.plugin_api import Finding, Severity
from radar.store import Store


def center():
    return AlertCenter(Store(":memory:"))


def f(key="k1", sev=Severity.MEDIUM, ev=None, **kw):
    return Finding(key=key, title=f"title {key}", severity=sev, evidence=ev or [], **kw)


def test_new_finding_pops_once_and_updates_merge_evidence():
    ac = center()
    popped = ac.ingest("p", [f(ev=[{"a": "1"}])])
    assert len(popped) == 1 and ac.count_active() == 1
    again = ac.ingest("p", [f(ev=[{"a": "2"}, {"a": "1"}])])
    assert again == []
    alert = ac.active()[0]
    assert alert.evidence == [{"a": "2"}, {"a": "1"}]


def test_a_key_a_plugin_gives_as_a_number_is_kept_as_text_and_the_delivery_goes_through():
    # (a user's plug-in may write 4711 for "4711": the store always kept such a key as text - sorted among text keys
    #  it must not lose the whole delivery, scan after scan)
    ac = center()
    assert sorted(a.key for a in ac.ingest("myplugin", [f(4711), f("other")])) == ["4711", "other"]
    assert ac.ingest("myplugin", [f(4711)]) == []                              # the same alert, read again
    ac.ingest("myplugin", [f("all", supersedes=[4711])])                       # what takes its place names it so, too
    assert {a.key: a.status for a in ac.recent()}["4711"] == "muted"
    # the number and its text are one key: of two findings that take each other's place, one stays
    ac = center()
    assert len(ac.ingest("myplugin", [f(4711, supersedes=["b"]), f("b", supersedes=["4711"])])) == 1
    assert sorted(a.status for a in ac.recent()) == ["active", "muted"]


def test_whatever_a_plugin_writes_in_its_evidence_or_what_it_takes_the_place_of_the_delivery_goes_through():
    # (a user's plug-in may give a time that is no text, a name that is no text, a value JSON cannot hold, a line that
    #  is no row, one key where a list belongs: what can be taken as text is, the rest is left out - scan after scan)
    ac = center()
    odd = [{"Audit ID": "a1", "Time": 5}, {"Audit ID": "a2", "Time": "x"}, {"Audit ID": "a3", "Time": None},
           {"Audit ID": "a4", 7: "seven", ("a", "b"): "pair", "Odd": object(), "Nested": {("t",): 1}}, "no row"]
    for _scan in range(2):
        ac.ingest("myplugin", [f("odd", ev=odd)])
    ev = {r["Audit ID"]: r for r in ac.active()[0].evidence}
    assert [ev[k]["Time"] for k in ("a1", "a2", "a3")] == ["5", "x", ""] and len(ev) == 4
    assert ev["a4"]["7"] == "seven" and ev["a4"]["('a', 'b')"] == "pair" and isinstance(ev["a4"]["Odd"], str)
    ac.ingest("myplugin", [f(5)])
    assert len(ac.ingest("myplugin", [f("all", supersedes=5), f("none", supersedes=object())])) == 2
    assert {a.key: a.status for a in ac.recent()}["5"] == "muted"           # (one key alone: the alert "5")


def test_a_row_without_an_id_holding_names_of_mixed_kinds_goes_through_scan_after_scan():
    # (a row without a log entry's id is known by its content, its names sorted: a number next to a text cannot be)
    ac = center()
    odd = [{"Time": "2026-11-01 10:00", "Details": {1: "a", "b": 2}}]
    for _scan in range(3):
        ac.ingest("myplugin", [f("odd", ev=odd)])
    assert [r["Details"] for r in ac.active()[0].evidence] == [str({1: "a", "b": 2})]


def test_odd_values_a_plugin_writes_in_its_finding_never_make_the_delivery_fail():
    # (a time where text belongs, a score that is no number, no title, a factor that is no pair: what can be taken as
    #  text or a number is, the rest is left out or given its default - for a new alert, one read again and one judged
    #  anew, scan after scan)
    when = datetime(2026, 11, 9, 10, 0, tzinfo=timezone.utc)
    odd = {"a time in a field": {"fields": {"Account": "anna@contoso.com", "When": when}},
           "a score that is NaN": {"score": float("nan")},
           "a score that is infinite": {"score": float("-inf")},
           "a score as text": {"score": "high"},
           "no title": {"title": None},
           "no signal": {"signal": None},
           "fields that are no table": {"fields": ["Account", "anna@contoso.com"]},
           "factors that are no pairs": {"factors": [(None, "x"), ("ten", "y"), "z", (float("nan"), "w"), (5, "ok")]},
           "a level that is none": {"severity": "nonsense"},
           "subjects in one text": {"subjects": "anna@contoso.com"},
           "a time that is no time": {"occurred_at": "yesterday"}}
    failed = []
    for name, values in odd.items():
        ac = center()
        try:
            for _scan in range(2):
                finding = f("k", score=50)
                for attr, value in values.items():
                    setattr(finding, attr, value)
                ac.ingest("myplugin", [finding])
            ac.replace_assessment(finding)
            (alert,) = ac.recent()
            json.dumps(alert.fields, allow_nan=False)
            assert alert.title and 0 <= alert.score <= 100, (alert.title, alert.score)
        except Exception as exc:  # noqa: BLE001
            failed.append(f"{name}: {type(exc).__name__}: {exc}")
    assert failed == []
    ac = center()
    ac.ingest("myplugin", [f("k", fields={"When": when}, factors=[(5, "ok"), (None, "x")], score=float("nan"))])
    (alert,) = ac.recent()
    assert alert.fields["When"] == str(when) and alert.factors == [(5, "ok")] and alert.score == 55   # (Medium's)


def test_lists_a_plugin_hands_over_as_one_value_that_is_no_list_never_make_the_delivery_fail():
    # (evidence, subjects, keys, factors or links given as one number, keys that are no keys: what cannot be read as a
    #  list is left out - scan after scan, the alert as rated)
    odd = {"evidence": 5, "subjects": 5, "keys": 5, "factors": 5, "links": 5, "keys that are no keys": ["x", 7]}
    failed = []
    for name, value in odd.items():
        ac = center()
        try:
            for _scan in range(2):
                finding = f("k", score=50, rule_id="distributed_attack", fields={"Account": "anna@contoso.com"},
                            subjects=["anna@contoso.com"], factors=[(50, "rated 50")])
                setattr(finding, name.split()[0], value)
                ac.ingest("myplugin", [finding])
            (alert,) = ac.recent()
            assert alert.status == "active" and alert.score == 50
        except Exception as exc:  # noqa: BLE001
            failed.append(f"{name}: {type(exc).__name__}: {exc}")
    assert failed == []


@pytest.mark.parametrize("given", ["2026-11-09T10:30:00+00:00", "2026-11-09T05:30:00-05:00", "2026-11-09T10:30:00"],
                         ids=["utc", "another-zone", "no-zone"])
def test_a_time_a_plugin_gives_as_iso_text_is_the_alerts_time(given):
    # (one without its zone is UTC, as the store keeps its times)
    happened = datetime(2026, 11, 9, 10, 30, tzinfo=timezone.utc)
    ac = center()
    ac.ingest("myplugin", [f("k", score=50, occurred_at=given)])
    (alert,) = ac.recent()
    assert alert.occurred_at == happened and alert.when == happened


class NoText:
    """A value a plug-in hands over that can not be written as text."""

    def __str__(self):
        raise RuntimeError("no text")


@pytest.mark.parametrize("what", ["severity", "evidence time", "a name in the evidence"])
def test_a_value_that_can_not_be_written_as_text_does_not_stop_the_delivery(what):
    ac = center()
    finding = f("k", score=60)
    if what == "severity":
        finding.severity = NoText()
    elif what == "evidence time":
        finding.evidence = [{"Sign-in ID": "s1", "Time": NoText()}]
    else:
        finding.evidence = [{"Sign-in ID": "s1", NoText(): "x"}]
    assert [a.key for a in ac.ingest("myplugin", [finding])] == ["k"]


@pytest.mark.parametrize("created", [5, datetime(2026, 12, 14, 9, 30, tzinfo=timezone.utc), "yesterday"],
                         ids=["number", "datetime", "no time"])
def test_a_reassessment_whose_evidence_gives_its_time_as_no_text_is_stored(created):
    ac = center()
    ac.ingest("myplugin", [f("k", score=50, ev=[{"Sign-in ID": "s1", "_created": "2026-12-14T08:00:00+00:00"}])])
    ac.replace_assessment(f("k", score=60, ev=[{"Sign-in ID": "s2", "_created": created}]))
    assert ac.recent()[0].score == 60


@pytest.mark.parametrize("when", ["0001-01-01T00:00:00+00:00", "9999-12-31T23:59:59+00:00"])
def test_a_finding_dated_at_the_ends_of_the_calendar_does_not_stop_the_delivery(when):
    # (what ties it to others, earlier alerts of its rule, responses: looked for in days around it - cut at the calendar)
    ac = center()
    about_anna = dict(score=50, rule_id="distributed_attack", fields={"User": "anna@contoso.com"},
                      subjects=["anna@contoso.com"])
    odd = f("t", **about_anna)
    odd.occurred_at = when
    found = [odd, f("u", **about_anna)]
    assert [a.key for a in ac.ingest("signin_threats", found)] == ["t", "u"]


def test_evidence_whose_time_is_no_time_does_not_stop_the_delivery_when_a_response_is_on_record():
    now = datetime.now(timezone.utc)
    ac = center()
    revoked = Finding(key="revoked|anna", rule_id="session_revocations", severity=Severity.INFO, score=0,
                      title="Sessions revoked", signal="sessions_revoked", subjects=["anna@contoso.com"],
                      fields={"User": "anna@contoso.com", "Initiated by": "admin@contoso.com"},
                      occurred_at=now - timedelta(hours=20))
    ac.ingest("directory_audit", [revoked], now=now)
    theft = f("theft", score=60, rule_id="session_theft", fields={"User": "anna@contoso.com"},
              subjects=["anna@contoso.com"], occurred_at=now - timedelta(days=1),
              ev=[{"Sign-in ID": "s9", "Result": "Success", "_created": "yesterday"}])
    assert "theft" in [a.key for a in ac.ingest("signin_threats", [theft], now=now)]


def row(sid, t, result="Failure 50053: The account is locked", **kw):
    return {"Time": f"2026-11-09 {t}:00", "Result": result, "Sign-in ID": sid, "_created": f"2026-11-09T{t}:00+00:00", **kw}


def test_rerendered_row_replaces_old_copy_instead_of_duplicating():
    ac = center()
    ac.ingest("p", [f(ev=[row("s1", "10:00", result="Failure 50053: This error can be returned for two reasons ...")])])
    ac.ingest("p", [f(ev=[row("s2", "11:00"), row("s1", "10:00")])])
    ev = ac.active()[0].evidence
    assert [r["Sign-in ID"] for r in ev] == ["s2", "s1"] and ev[1]["Result"] == "Failure 50053: The account is locked"


def test_rescore_drops_rows_it_excluded_but_keeps_older_and_non_interactive_ones():
    ac = center()
    old = [row("own", "13:57", result="Failure 50074"), row("a2", "14:29"), row("a1", "08:00"),
           row("bg", "12:00", Type="Non-interactive"), row("early", "01:00")]
    ac.ingest("p", [f(sev=Severity.HIGH, score=90, ev=old)])
    _, after = ac.replace_assessment(f(sev=Severity.MEDIUM, score=50, ev=[row("a2", "14:29"), row("a1", "08:00")]))
    assert [r["Sign-in ID"] for r in after.evidence] == ["a2", "bg", "a1", "early"]  # 'own' was excluded on purpose


def test_the_fields_come_from_the_finding_the_score_comes_from():
    """A later, lower finding of the same alert leaves its explanation alone - score, title, factors AND fields
    (a "Risk score" of 0 under a score of 100 contradicted itself); what it saw is collected all the same."""
    ac = center()
    high = f(sev=Severity.HIGH, score=100, factors=[(100, "simultaneous use")], ev=[row("s1", "10:00")],
             fields={"Risk score": "100/100", "Judged side": "Ashburn, US"})
    low = f(sev=Severity.INFO, score=0, factors=[(0, "one device on two network paths")], ev=[row("s2", "11:00")],
            fields={"Risk score": "0/100", "Judged side": "Toronto, CA", "Session ID": "S"})
    ac.ingest("p", [high])
    ac.ingest("p", [low])
    a = ac.active()[0]
    assert (a.score, a.factors) == (100, [(100, "simultaneous use")])
    assert a.fields == {"Risk score": "100/100", "Judged side": "Ashburn, US"}
    assert [r["Sign-in ID"] for r in a.evidence] == ["s2", "s1"]
    ac.ingest("p", [f(sev=Severity.HIGH, score=100, fields={"Risk score": "100/100", "Judged side": "Reykjavik, IS"})])
    assert ac.active()[0].fields["Judged side"] == "Reykjavik, IS"  # as high: it is the explanation now


def test_below_min_severity_is_muted_until_escalated():
    ac = center()
    assert ac.ingest("p", [f(sev=Severity.INFO)], min_severity=Severity.LOW) == []
    assert ac.count_active() == 0
    assert len(ac.ingest("p", [f(sev=Severity.LOW)], min_severity=Severity.LOW)) == 1


def test_dismissed_does_not_reappear_unless_escalated():
    ac = center()
    a = ac.ingest("p", [f(sev=Severity.MEDIUM)])[0]
    ac.dismiss([a.id])
    assert ac.ingest("p", [f(sev=Severity.MEDIUM)]) == []
    assert ac.count_active() == 0
    assert len(ac.ingest("p", [f(sev=Severity.HIGH)])) == 1
    assert ac.active()[0].severity == Severity.HIGH


def test_snooze_and_wake():
    ac = center()
    a = ac.ingest("p", [f()])[0]
    now = datetime.now(timezone.utc)
    ac.snooze([a.id], 10, now=now)
    assert ac.count_active() == 0
    assert ac.wake_due_snoozes(now + timedelta(minutes=5)) == 0
    assert ac.wake_due_snoozes(now + timedelta(minutes=11)) == 1
    assert ac.count_active() == 1


def test_active_sorted_by_severity():
    ac = center()
    ac.ingest("p", [f("low", Severity.LOW), f("high", Severity.HIGH), f("med", Severity.MEDIUM)])
    assert [a.key for a in ac.active()] == ["high", "med", "low"]


def test_system_alert_pops_once_and_resolve_allows_repop():
    ac = center()
    assert ac.raise_system("auth", "Sign-in required", "x") is not None
    assert ac.raise_system("auth", "Sign-in required", "x") is None
    assert ac.resolve_system("auth")
    assert ac.raise_system("auth", "Sign-in required", "x") is not None


def test_new_alerts_are_unseen_until_marked_and_escalation_makes_them_new_again():
    ac = center()
    a = ac.ingest("p", [f("k", Severity.MEDIUM)])[0]
    assert not a.seen and ac.count_unseen() == 1
    ac.mark_seen([a.id])
    assert ac.get(a.id).seen and ac.count_unseen() == 0
    ac.ingest("p", [f("k", Severity.MEDIUM)])  # same severity: stays seen
    assert ac.get(a.id).seen
    ac.ingest("p", [f("k", Severity.HIGH)])  # got worse: new again
    assert not ac.get(a.id).seen


def test_snoozed_alert_comes_back_as_seen():
    ac = center()
    a = ac.ingest("p", [f()])[0]
    ac.mark_seen([a.id])
    now = datetime.now(timezone.utc)
    ac.snooze([a.id], 5, now=now)
    ac.wake_due_snoozes(now + timedelta(minutes=6))
    assert ac.get(a.id).status == "active" and ac.get(a.id).seen


def test_escalation_ends_a_snooze_but_same_severity_keeps_it():
    ac = center()
    a = ac.ingest("p", [f("k", Severity.MEDIUM)])[0]
    ac.mark_seen([a.id])
    ac.snooze([a.id], 10080)  # 1 week
    assert ac.ingest("p", [f("k", Severity.MEDIUM)]) == [] and ac.get(a.id).status == "snoozed"
    popped = ac.ingest("p", [f("k", Severity.HIGH)])  # e.g. the attack got past the password
    b = ac.get(a.id)
    assert [x.id for x in popped] == [a.id] and b.status == "active" and b.snooze_until is None and not b.seen


def test_escalation_of_an_open_reminder_pops_it_again():
    ac = center()
    a = ac.ingest("p", [f("k", Severity.LOW)])[0]
    assert ac.ingest("p", [f("k", Severity.LOW)]) == []  # unchanged: no new pop-up
    assert [x.id for x in ac.ingest("p", [f("k", Severity.HIGH)])] == [a.id]  # worse: window again, with attention


def test_dismiss_all_and_purge():
    ac = center()
    ac.ingest("p", [f("a"), f("b")])
    ac.dismiss_all()
    assert ac.count_active() == 0
    assert ac.purge(0, now=datetime.now(timezone.utc) + timedelta(days=1)) == 2
