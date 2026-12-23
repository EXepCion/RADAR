"""Role alerts: one assignment is one decision however often Microsoft logs it - and the same role given twice is two,
whatever else agrees; the decision a plug-in names is the same before and after the store kept it, also for an entry
stored before entries carried their id; an alert never disappears into one nobody is shown (below the threshold,
switched off, a signal); what an alert came back for is said only while it is why the alert is there - and also when a
merge that would have hidden it did not happen. (The entries are shaped as Microsoft logs them; one assignment can
be logged up to three times, by entries of three names, a few minutes apart - Microsoft documents none of it.)"""
import json
from datetime import timedelta

import pytest

from radar.alerts import ACTIVE, DISMISSED, MERGED_KEY_FIELD, MUTED, REOPENED_FIELD, AlertCenter, _decision_of, _unheld
from radar.plugin_api import Finding, Severity
from radar.plugins import directory_audit as da
from radar.quiet import Quiet
from radar.store import Store

from earlier_version import earlier_version  # noqa: F401  (the release before, run side by side)
from test_audit_watch_gaps import ADMIN, Watch, entry
from test_fix_ties import HOTEL, SESSION, NOW as TIES_NOW, finding as step, k as proof
from test_one_assignment_once import SP2, directory_entry, pim_entry, role_alert
from test_open_again import ANNA, NOW, by_key, finding

BOB = "bob@contoso.com"

GA = "Global Administrator"


def store_and_watch(tmp_path):
    return Watch(tmp_path), AlertCenter(Store(":memory:"))


def seen_and_dismissed(ac, found):
    alert = role_alert(ac.ingest("directory_audit", found))
    ac.dismiss([alert.id])
    return alert


def back(ac, found):
    """The alerts that come back for an entry they did not hold (not for a higher rating)."""
    return [a.id for a in ac.ingest("directory_audit", found) if REOPENED_FIELD in a.fields]


def test_these_tests_tell_a_return_for_an_entry_from_one_for_a_higher_rating(tmp_path):
    watch, ac = store_and_watch(tmp_path)
    alert = seen_and_dismissed(ac, watch.scan(directory_entry(1, "Directory Readers", minute=5)))
    assert back(ac, watch.scan(directory_entry(2, GA, minute=9))) == [alert.id]


def test_an_entry_read_again_stays_in_its_decision(tmp_path):
    watch = Watch(tmp_path)
    first, echo = directory_entry(1, GA, minute=5), pim_entry(2, GA, minute=6)
    marks = [[row["_decision"] for row in role_alert(watch.scan(*batch)).evidence]
             for batch in ((first,), (first, echo), (first, echo), (echo,))]
    assert len({m for scan in marks for m in scan}) == 1
    assert len(next(iter(watch.state.get("role_decisions").values()))) == 1


# ------------------------------------------------------------------------- the same role given twice is two decisions
def test_the_same_role_given_again_to_the_same_account_within_minutes_is_a_decision_of_its_own(tmp_path):
    watch, ac = store_and_watch(tmp_path)
    first = directory_entry(1, GA, minute=5)
    alert = seen_and_dismissed(ac, watch.scan(first))
    again = directory_entry(2, GA, minute=9)                    # taken away in between, or not: given once more
    assert back(ac, watch.scan(first, again)) == [alert.id]
    assert ac.get(alert.id).fields[REOPENED_FIELD].startswith("1 entry")


def test_its_second_log_entry_and_the_directorys_own_bring_nothing_back_in_whatever_scan_they_are_read(tmp_path):
    watch, ac = store_and_watch(tmp_path)
    asked = pim_entry(1, GA, minute=5, activity="Add eligible member to role in PIM requested (permanent)")
    alert = seen_and_dismissed(ac, watch.scan(asked))
    done = pim_entry(2, GA, minute=5, activity="Add eligible member to role in PIM completed (permanent)")
    assert back(ac, watch.scan(asked, done)) == []
    # the directory's entry of an assignment made in PIM is PIM's own (initiated by MS-PIM): no decision of the admin
    own = {**directory_entry(3, GA, minute=6), "activityDisplayName": "Add eligible member to role",
           "initiatedBy": {"app": {"displayName": "MS-PIM"}}}
    assert back(ac, watch.scan(done, own)) == []                # (the first one no longer among what the scan reads)
    assert ac.get(alert.id).status == DISMISSED and len(ac.get(alert.id).evidence) == 2


def test_the_entry_that_comes_first_in_the_log_may_be_read_last(tmp_path):
    watch, ac = store_and_watch(tmp_path)
    late = pim_entry(2, GA, minute=6)
    alert = seen_and_dismissed(ac, watch.scan(late))
    assert back(ac, watch.scan(late, directory_entry(1, GA, minute=5))) == []
    assert ac.get(alert.id).status == DISMISSED


def test_two_assignments_read_in_one_scan_with_both_entries_each_are_two_decisions_not_four(tmp_path):
    watch, ac = store_and_watch(tmp_path)
    alert = seen_and_dismissed(ac, watch.scan(directory_entry(1, "Directory Readers", minute=1)))
    more = [directory_entry(2, GA, minute=10), pim_entry(3, GA, minute=11),
            directory_entry(4, GA, sp=SP2, name="svc-other", minute=12), pim_entry(5, GA, sp=SP2, name="svc-other", minute=13)]
    assert back(ac, watch.scan(*more)) == [alert.id]
    assert ac.get(alert.id).fields[REOPENED_FIELD].startswith("2 entries")


def test_the_window_is_counted_from_the_decisions_first_entry_and_does_not_move_on(tmp_path):
    watch, ac = store_and_watch(tmp_path)
    first = directory_entry(1, GA, minute=0)
    alert = seen_and_dismissed(ac, watch.scan(first))
    assert back(ac, watch.scan(first, pim_entry(2, GA, minute=14))) == []            # within a quarter of an hour: its echo
    # an entry of a third name 28 minutes after the first: no line of that decision, however close to the last one
    # (nor of any decision of the directory's pair: PIM's "completed" is one of PIM's own pair)
    late = pim_entry(3, GA, minute=28, activity="Add member to role in PIM completed (permanent)")
    assert back(ac, watch.scan(late)) == [alert.id]


def test_an_entry_a_quarter_of_an_hour_later_is_no_echo(tmp_path):
    watch, ac = store_and_watch(tmp_path)
    first = directory_entry(1, GA, minute=0)
    alert = seen_and_dismissed(ac, watch.scan(first))
    assert back(ac, watch.scan(first, pim_entry(2, GA, minute=16))) == [alert.id]


def test_wider_or_for_longer_is_another_decision(tmp_path):
    watch, ac = store_and_watch(tmp_path)
    scoped = {**directory_entry(1, GA, minute=5), "activityDisplayName": "Add scoped member to role"}
    alert = seen_and_dismissed(ac, watch.scan(scoped))
    whole = pim_entry(2, GA, minute=7)                           # for the whole tenant, two minutes later
    assert back(ac, watch.scan(scoped, whole)) == [alert.id]
    ac.dismiss([alert.id])
    for_a_time = pim_entry(3, "Directory Readers", minute=20, activity="Add member to role in PIM requested (timebound)")
    assert back(ac, watch.scan(for_a_time)) == [alert.id]
    ac.dismiss([alert.id])
    for_good = pim_entry(4, "Directory Readers", minute=22, activity="Add member to role in PIM completed (permanent)")
    assert back(ac, watch.scan(for_a_time, for_good)) == [alert.id]


def test_another_receiver_is_another_decision_even_under_the_same_name(tmp_path):
    watch, ac = store_and_watch(tmp_path)
    alert = seen_and_dismissed(ac, watch.scan(directory_entry(1, GA, minute=5)))
    twin = pim_entry(2, GA, sp=SP2, minute=6)                    # another application, named the same
    assert back(ac, watch.scan(twin)) == [alert.id]


def test_eligible_and_active_a_minute_apart_are_two_decisions(tmp_path):
    watch, ac = store_and_watch(tmp_path)
    first = pim_entry(1, "Directory Readers", minute=5, activity="Add eligible member to role in PIM completed (permanent)")
    alert = seen_and_dismissed(ac, watch.scan(first))
    assert back(ac, watch.scan(first, pim_entry(2, "Directory Readers", minute=6))) == [alert.id]


def test_in_pim_for_groups_the_group_is_not_who_got_it():
    e = entry(1, "Add member to role in PIM completed (permanent)", category="GroupManagement", targets=[
        {"type": "Role", "id": "r", "displayName": "Member"}, {"type": "Group", "id": "g1", "displayName": "Tier0 Admins"},
        {"type": "User", "id": "u1", "userPrincipalName": "anna@contoso.com"}])
    assert json.loads(da._decision(e))[-1] == ["u1"] and da._received(e) == {"u1": "anna@contoso.com"}
    assert da._decision({**e, "targetResources": e["targetResources"][:2]}) == ""   # (names nobody who got it)


def test_what_the_scans_before_saw_is_kept_per_actor_and_day_and_within_bounds(tmp_path):
    # (how many days are kept: test_role_memory)
    watch = Watch(tmp_path)
    for day in ("2026-11-01", "2026-11-02"):
        e = directory_entry(1, GA)
        watch.scan({**e, "id": f"e-{day}", "activityDateTime": f"{day}T10:05:00Z"})
    kept = watch.state.get("role_decisions")
    first = f"{da.parse_time('2026-11-01T10:05:00Z').astimezone():%Y-%m-%d}"       # (the day where this PC stands)
    assert len(kept) == 2 and f"{ADMIN}|{first}" in kept
    seen: list[dict] = []
    cuts: dict = {}
    many = [directory_entry(i, GA, sp=f"aaaaaaaa-0000-4000-8000-{i:012d}") for i in range(da.DECISIONS_KEPT + 50)]
    da.decide(many, seen, cuts)
    assert len(seen) == da.DECISIONS_KEPT and len(cuts) == 1             # (and where the kept ones begin)
    again = da.decide(many, seen, cuts)                                  # all of them read again
    assert not again.new and len(again.beyond) == 50 and len(seen) == da.DECISIONS_KEPT


def test_an_alert_an_earlier_version_stored_does_not_come_back_for_the_second_entry(tmp_path):
    watch, ac = store_and_watch(tmp_path)
    first = directory_entry(1, GA, minute=5)
    found = watch.scan(first)
    for f in found:                                              # as stored before rows named their decision
        f.evidence = [{k: v for k, v in row.items() if not k.startswith("_")} for row in f.evidence]
    seen_and_dismissed(ac, found)
    assert back(ac, watch.scan(first, pim_entry(2, GA, minute=6))) == []


# ---------------------------------------------------------------------------------------------- the store's part
def row(i, decision=None, **kw):
    return {"Time": f"2026-11-03 10:{i:02d}", "Activity": "x", "Audit ID": f"a{i}",
            **({} if decision is None else {"_decision": decision}), **kw}


def test_the_store_counts_a_decision_once_and_takes_whatever_a_plugin_wrote():
    assert _unheld([row(1, "d1")], [row(1, "d1"), row(2, "d1"), row(3, "d2"), row(4, "d2"), row(5)]) == [row(3, "d2"), row(5)]
    assert _unheld([row(1)], [row(2, ""), row(3, None)]) == [row(2, ""), row(3, None)]      # no decision named: each counts
    for odd in (["a", 1], {"a": 1}, 7, 0.5, object()):          # never an error, whatever stands there
        assert len(_unheld([row(1, odd)], [row(2, odd), row(3, "other")])) == 1


def test_the_store_knows_no_time_of_a_decision():
    import radar.alerts as alerts
    assert not hasattr(alerts, "DECISION_WINDOW") and not hasattr(alerts, "DECISION_AT")
    old = {**row(1, "d1"), "_decided_at": "not a time"}
    assert _unheld([old], [{**row(2, "d1"), "_decided_at": "2026-11-03T10:00:00"}]) == []


@pytest.mark.parametrize("decision", [("role", "u1"), {"role": "r", 2: "u1"}, {"b": 1, 2: "a", "c": [3, ("x", 4)]}])
def test_a_decision_a_plugin_names_by_a_tuple_or_a_dict_is_the_same_decision_after_the_store_kept_it(decision):
    # the store keeps a row as JSON: a tuple comes back as a list, a key that is no text as text (keys of several kinds
    # cannot even be sorted before) - the text of the decision must not change with it
    stored = json.loads(json.dumps([row(1, decision)]))
    assert _decision_of(stored[0]) == _decision_of(row(1, decision))
    assert _unheld(stored, [row(2, decision)]) == []
    assert _decision_of(row(1, "d1")) == "d1"                    # (text as it is: what alerts hold keeps matching)


@pytest.mark.parametrize("decision", [("role", "u1"), {"role": "r", 2: "u1"}])
def test_the_second_entry_of_a_decision_named_by_a_tuple_or_a_dict_brings_no_dismissed_alert_back(decision):
    ac = AlertCenter(Store(":memory:"))
    alert = ac.ingest("p", [assignments(50, [row(1, decision)])], now=NOW)[0]
    ac.dismiss([alert.id])
    assert ac.ingest("p", [assignments(50, [row(2, decision)])], now=NOW) == []
    assert ac.get(alert.id).status == DISMISSED


def test_an_entry_stored_without_its_id_holds_its_decision_so_the_decisions_next_entry_is_none_new():
    stored = [{"Time": "2026-11-03 10:01", "Activity": "Add member to role"}]     # as stored before rows carried the id
    first = {"Audit ID": "a1", "Time": "2026-11-03 10:01", "Activity": "Add member to role", "_decision": "d"}
    echo = {"Audit ID": "a2", "Time": "2026-11-03 10:02", "Activity": "Add member to role outside of PIM",
            "_decision": "d"}
    assert _unheld(stored, [first, echo]) == [] and _unheld(stored, [echo, first]) == []    # (in either order)


# ------------------------------------------------------------------------- an alert nobody is shown hides no other
def test_nothing_is_merged_into_an_alert_below_the_threshold():
    ac = AlertCenter(Store(":memory:"))
    popped = ac.ingest("p", [finding("one", 50), finding("host", 10, supersedes=["one"])], now=NOW)
    assert [a.key for a in popped] == ["one"]
    one = by_key(ac)["one"]
    assert one.status == ACTIVE and "Merged into" not in one.fields and by_key(ac)["host"].status == MUTED
    assert ac.ingest("p", [finding("one", 50), finding("host", 10, supersedes=["one"])], now=NOW) == []
    assert by_key(ac)["one"].status == ACTIVE


def test_nothing_is_merged_into_a_signal_or_an_alert_switched_off():
    ac = AlertCenter(Store(":memory:"))
    ac.ingest("p", [finding("one", 50), finding("host", 60, supersedes=["one"], signal="guest_invite")], now=NOW)
    assert by_key(ac)["one"].status == ACTIVE


def test_an_alert_an_earlier_version_merged_into_one_nobody_is_shown_stays_hidden_and_gets_its_key():
    # as an earlier version left it: merged into "host" (below the threshold) by a title no alert carries. The finding
    # of "host" that takes its place names the alert it is in: merged into it by its key from now on - and, hidden
    # before the update, it stays hidden, as that version kept it (no burst of old alerts). (One this version merged
    # into an alert that stops being shown comes back: test_merged_stays.)
    ac = AlertCenter(Store(":memory:"))
    ac.ingest("p", [finding("one", 50)], now=NOW)
    ac.ingest("p", [finding("host", 10)], now=NOW)
    one = by_key(ac)["one"]
    ac._store.execute("UPDATE alerts SET status=?, fields=? WHERE id=?",
                      (MUTED, '{"Account": "%s", "Merged into": "host"}' % ANNA, one.id))
    for _scan in range(2):
        popped = ac.ingest("p", [finding("one", 50), finding("host", 10, supersedes=["one"])], now=NOW)
        one = by_key(ac)["one"]
        assert popped == [] and one.status == MUTED and one.fields[MERGED_KEY_FIELD] == "host"


def test_into_an_alert_the_user_dismissed_a_new_alert_is_merged_as_before():
    ac = AlertCenter(Store(":memory:"))
    ac.ingest("p", [finding("host", 60)], now=NOW)
    ac.dismiss([by_key(ac)["host"].id])
    assert ac.ingest("p", [finding("one", 50), finding("host", 60, supersedes=["one"])], now=NOW) == []
    assert by_key(ac)["one"].status == MUTED and by_key(ac)["one"].fields["Merged into"]


def test_an_alert_in_the_reminders_does_not_leave_for_one_the_user_dismissed():
    # it is open, the user has not dealt with it: merged into what is out of sight it would vanish without a word
    ac = AlertCenter(Store(":memory:"))
    ac.ingest("p", [finding("one", 50), finding("host", 60)], now=NOW)
    ac.dismiss([by_key(ac)["host"].id])
    ac.ingest("p", [finding("one", 50), finding("host", 60, supersedes=["one"])], now=NOW)
    assert by_key(ac)["one"].status == ACTIVE and "Merged into" not in by_key(ac)["one"].fields
    ac.reactivate([by_key(ac)["host"].id])  # the other one is in sight again: now it takes its place
    ac.ingest("p", [finding("one", 50), finding("host", 60, supersedes=["one"])], now=NOW)
    assert by_key(ac)["one"].status == MUTED


def test_nothing_is_merged_into_an_alert_switched_off_although_switching_it_off_dismissed_it():
    # "Don't remind me again" dismisses the open alert (App.quiet_alert): it is switched off, not merely dismissed.
    # Bob's new alert - the entry is for Anna, it does not cover him - would never be shown
    ac = AlertCenter(Store(":memory:"))

    def both(**kw):
        return finding("both", 60, fields={"Accounts": f"{ANNA}, {BOB}"}, subjects=[ANNA, BOB], **kw)

    ac.ingest("signin_threats", [both()], now=NOW)
    off = Quiet("distributed_attack", ANNA, NOW + timedelta(days=30), int(Severity.HIGH), NOW - timedelta(days=1))
    ac.dismiss([by_key(ac)["both"].id])
    popped = ac.ingest("signin_threats", [finding("one", 50, fields={"Account": BOB}, subjects=[BOB]),
                                          both(supersedes=["one"])], now=NOW, quiet=[off])
    one = by_key(ac)["one"]
    assert [a.key for a in popped] == ["one"] and one.status == ACTIVE and "Merged into" not in one.fields


def unseen_host():
    """An alert below the threshold that takes the place of the role alert "k": nothing is merged into it."""
    return Finding(key="host", title="host", severity=Severity.INFO, score=10, supersedes=["k"])


@pytest.mark.parametrize("reads", range(4))
def test_a_dismissal_while_the_scan_works_on_a_held_back_alert_is_not_undone(monkeypatch, reads):
    # the scan has stored the alert as back (for an entry it did not hold) and goes on to decide whether it is merged;
    # the user presses Dismiss before the scan's next read of the store, or a few reads later: the dismissal stands
    ac = AlertCenter(Store(":memory:"))
    alert = ac.ingest("p", [assignments(50, [row(1)])])[0]
    ac.dismiss([alert.id])
    real, after = ac._store.query_one, []

    def meanwhile(sql, params=()):
        if len(after) <= reads and real("SELECT status FROM alerts WHERE id=?", (alert.id,))["status"] == ACTIVE:
            after.append(sql)
            if len(after) > reads:
                ac.dismiss([alert.id])
        return real(sql, params)

    monkeypatch.setattr(ac._store, "query_one", meanwhile)
    assert ac.ingest("p", [assignments(50, [row(1), row(2)]), unseen_host()]) == []
    assert len(after) == reads + 1 and ac.get(alert.id).status == DISMISSED


# ------------------------------------------------------------------------------ what it came back for, while true
def assignments(score, rows):
    """The admin's role assignments (alert "k"): each row a log entry."""
    return Finding(key="k", rule_id="role_assignment", severity=Severity.HIGH if score >= 70 else Severity.MEDIUM,
                   score=score, title="t", fields={"Initiated by": ADMIN}, subjects=[ADMIN], evidence=rows,
                   new_entries_reopen=True)


def came_back(ac):
    alert = ac.ingest("p", [assignments(50, [row(1)])])[0]
    ac.dismiss([alert.id])
    assert REOPENED_FIELD in ac.ingest("p", [assignments(50, [row(1), row(2)])])[0].fields
    return alert, assignments


def shown_host():
    """A new alert, on screen, that takes the place of the role alert "k"."""
    return Finding(key="host", title="All of the admin's changes", severity=Severity.HIGH, score=85,
                   fields={"Initiated by": ADMIN}, subjects=[ADMIN], supersedes=["k"])


def test_an_alert_that_comes_back_rated_worse_no_longer_says_what_it_came_back_for_before():
    ac = AlertCenter(Store(":memory:"))
    alert, f = came_back(ac)
    ac.dismiss([alert.id])
    assert REOPENED_FIELD in ac.get(alert.id).fields             # (in the history it still says why it was there)
    popped = ac.ingest("p", [f(80, [row(1), row(2)])])           # the same entries, rated High now
    assert [a.id for a in popped] == [alert.id] and REOPENED_FIELD not in popped[0].fields


def test_an_open_alert_shown_again_because_it_got_worse_no_longer_says_it_either():
    ac = AlertCenter(Store(":memory:"))
    alert, f = came_back(ac)
    popped = ac.ingest("p", [f(80, [row(1), row(2)])])
    assert [a.id for a in popped] == [alert.id] and REOPENED_FIELD not in popped[0].fields


@pytest.mark.parametrize("dismissed", [False, True])
def test_what_an_open_alert_of_the_release_before_came_back_for_goes_at_the_update(earlier_version, tmp_path,  # noqa: F811
                                                                                    dismissed):
    # the release before kept what an alert came back for when it came back again for another reason (rated High):
    # whether it is why the alert is on screen cannot be told - an open one's card would begin with it, so it goes at
    # the update. One in the history keeps it as it is
    from radar.alerts import DISMISSED as GONE

    db = tmp_path / "radar.db"
    earlier_version(f"""
        ac = AlertCenter(Store(sys.argv[1]))
        def row(i):
            return {{"Time": f"2026-12-1{{i}} 10:00 UTC", "Activity": "Add member to role", "Targets": f"user{{i}}@contoso.com",
                    "Audit ID": f"a{{i}}"}}
        def f(score, rows):
            return Finding(key="r", rule_id="role_assignment", severity=sev(score), score=score, title="Admin role assignments",
                           fields={{"Initiated by": ANNA}}, subjects=[ANNA], evidence=rows, new_entries_reopen=True,
                           factors=[(score, "rated")], occurred_at=NOW)
        ac.ingest("directory_audit", [f(50, [row(1)])], Severity.LOW, now=NOW)
        ac.dismiss([by_key(ac)["r"].id])
        ac.ingest("directory_audit", [f(50, [row(1), row(2)])], Severity.LOW, now=NOW)   # back for user2's entry
        ac.dismiss([by_key(ac)["r"].id])
        ac.ingest("directory_audit", [f(80, [row(1), row(2)])], Severity.LOW, now=NOW)   # back: rated High now
        if {dismissed}:
            ac.dismiss([by_key(ac)["r"].id])
        a = by_key(ac)["r"]
        print(json.dumps([a.status, a.fields.get("Came back for")]))
    """, db)
    alert = {a.key: a for a in AlertCenter(Store(db)).recent()}["r"]     # this version opens the store
    assert alert.status == (GONE if dismissed else ACTIVE) and alert.severity == Severity.HIGH
    assert (REOPENED_FIELD in alert.fields) is dismissed


def test_read_again_as_it_is_it_keeps_saying_what_it_came_back_for():
    ac = AlertCenter(Store(":memory:"))
    alert, f = came_back(ac)
    assert ac.ingest("p", [f(50, [row(1), row(2)])]) == [] and REOPENED_FIELD in ac.get(alert.id).fields


def test_an_alert_the_user_puts_back_no_longer_says_what_radar_brought_it_back_for():
    ac = AlertCenter(Store(":memory:"))
    alert, _f = came_back(ac)
    ac.dismiss([alert.id])
    assert ac.reactivate([alert.id]) == 1
    assert REOPENED_FIELD not in ac.get(alert.id).fields         # it is back because the user put it back


def test_an_alert_that_comes_back_for_an_entry_says_so_also_when_the_merge_that_would_hide_it_did_not_happen():
    ac = AlertCenter(Store(":memory:"))
    alert = ac.ingest("p", [assignments(50, [row(1)])])[0]
    ac.dismiss([alert.id])
    popped = ac.ingest("p", [assignments(50, [row(1), row(2)]), unseen_host()])
    assert [a.id for a in popped] == [alert.id]                  # (nothing is merged into one nobody is shown)
    assert ac.get(alert.id).fields[REOPENED_FIELD].startswith("1 entry it did not hold when it was dismissed")


def test_an_alert_the_scan_merges_says_nothing_of_the_entry_it_would_have_come_back_for():
    ac = AlertCenter(Store(":memory:"))
    alert = ac.ingest("p", [assignments(50, [row(1)])])[0]
    ac.dismiss([alert.id])
    assert [a.key for a in ac.ingest("p", [assignments(50, [row(1), row(2)]), shown_host()])] == ["host"]
    after = ac.get(alert.id)
    assert after.status == MUTED and after.fields["Merged into"] and REOPENED_FIELD not in after.fields


def test_merged_by_the_scan_in_which_it_got_worse_it_still_says_what_it_came_back_for_before():
    # (it did not come back: it is merged - in the history it still says why it was there the last time)
    ac = AlertCenter(Store(":memory:"))
    alert, f = came_back(ac)
    ac.dismiss([alert.id])
    assert [a.key for a in ac.ingest("p", [f(80, [row(1), row(2)]), shown_host()])] == ["host"]
    after = ac.get(alert.id)
    assert after.status == MUTED and after.fields["Merged into"] and REOPENED_FIELD in after.fields


def said_it_came_back(ac, alert):
    """The alert as a return for an entry left it, then dismissed."""
    ac.dismiss([alert.id])
    fields = {**alert.fields, REOPENED_FIELD: "1 entry it did not hold when it was dismissed: 2026-11-03 10:02 x"}
    ac._store.execute("UPDATE alerts SET fields=? WHERE id=?", (json.dumps(fields), alert.id))


def test_an_alert_a_new_tie_brings_back_no_longer_says_what_it_came_back_for_before():
    ac = AlertCenter(Store(":memory:"))
    ac.ingest("signin_threats", [step("later", "sensitive_app", 35, 4.5, keys=[proof("session", SESSION, "matched")])],
              now=TIES_NOW)
    said_it_came_back(ac, by_key(ac)["later"])
    aitm = step("aitm", "aitm_replay", 80, 5, keys=[proof("session", SESSION), proof("address", HOTEL)])
    popped = ac.ingest("signin_threats", [aitm], now=TIES_NOW + timedelta(minutes=30))   # the earlier step, read late
    later = by_key(ac)["later"]
    assert "later" in {a.key for a in popped} and later.status == ACTIVE and REOPENED_FIELD not in later.fields


def test_an_alert_a_response_did_not_end_no_longer_says_what_it_came_back_for_before():
    ac = AlertCenter(Store(":memory:"))
    began = NOW - timedelta(days=10)
    signed_in = {"Sign-in ID": "x1", "Time": "", "User": ANNA, "Result": "Success",
                 "_created": (began + timedelta(minutes=40)).isoformat()}
    ac.ingest("signin_threats", [finding("theft", 40, rule="session_theft", days_ago=10, evidence=[signed_in])], now=began)
    said_it_came_back(ac, by_key(ac)["theft"])
    revoked = Finding(key="revoked|anna", rule_id="session_revocations", severity=Severity.INFO, score=0,
                      signal="sessions_revoked", subjects=[ANNA], title=f"Sessions revoked: {ANNA}",
                      occurred_at=began + timedelta(minutes=5), fields={"Account": ANNA, "Initiated by": "helpdesk@contoso.com"})
    ac.ingest("directory_audit", [revoked], now=NOW)               # and Anna's session signed in again after it
    theft = by_key(ac)["theft"]
    assert theft.status == ACTIVE and "did NOT end it" in theft.fields["Response"] and REOPENED_FIELD not in theft.fields


def came_back_for(scans, first=50):
    """What the role alert "k" says it came back for: stored with the first entry, dismissed, then the scans."""
    ac = AlertCenter(Store(":memory:"))
    alert = ac.ingest("p", [assignments(first, [row(1)])])[0]
    ac.dismiss([alert.id])
    for scan in scans:
        ac.ingest("p", scan)
    return ac.get(alert.id).fields.get(REOPENED_FIELD)


def test_what_a_dismissed_alert_came_back_for_names_three_entries_and_says_when_there_are_more():
    three = came_back_for([[assignments(50, [row(1), row(2), row(3), row(4)])]])
    assert three.startswith("3 entries it did not hold when it was dismissed: ") and not three.endswith(" ...")
    assert all(f"10:0{i} x" in three for i in (2, 3, 4))
    four = came_back_for([[assignments(50, [row(1), row(2), row(3), row(4), row(5)])]])
    assert four.startswith("4 entries ") and four.endswith(" ...") and four.count(" x") == 3


def test_the_same_finding_twice_in_one_delivery_says_what_the_alert_came_back_for_as_once():
    # (back rated worse and for an entry it did not hold. A user's plug-in may report one key twice in a delivery: the
    #  second is the same news, it changes nothing of what the first one brought back)
    once = came_back_for([[assignments(80, [row(1), row(2)])]], first=55)
    assert once and once.startswith("1 entry it did not hold")
    assert came_back_for([[assignments(80, [row(1), row(2)]), assignments(80, [row(1), row(2)])]], first=55) == once


def test_two_findings_of_one_key_in_a_delivery_each_with_an_entry_of_its_own_say_the_alert_came_back_for_both():
    for scan in ([assignments(80, [row(1), row(2)]), assignments(80, [row(1), row(3)])],
                 [assignments(80, [row(1), row(3)]), assignments(80, [row(1), row(2)])]):
        said = came_back_for([scan])
        assert said.startswith("2 entries it did not hold when it was dismissed: ") and "10:02" in said and "10:03" in said


def test_an_alert_back_for_being_worse_that_the_scan_does_not_merge_says_no_entries_it_came_back_for():
    # it comes back for its rating, not for new entries; named in the place of an alert the scan does not announce, it
    # is not merged (it got worse) - and says nothing of entries
    ac = AlertCenter(Store(":memory:"))
    ac.ingest("signin_threats", [finding("one", 50, fields={"Account": BOB}, subjects=[BOB])], now=NOW)
    ac.ingest("signin_threats", [finding("both", 55)], now=NOW)
    ac.dismiss([by_key(ac)["one"].id])
    announced = ac.ingest("signin_threats", [finding("one", 80, fields={"Account": BOB}, subjects=[BOB]),
                                             finding("both", 55, supersedes=["one"])], now=NOW)
    one = by_key(ac)["one"]
    assert [a.key for a in announced] == ["one"] and one.status == ACTIVE and "Merged into" not in one.fields
    assert REOPENED_FIELD not in one.fields
