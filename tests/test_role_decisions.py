"""Which role entries are lines of one decision. Microsoft logs one assignment by two entries of one pair - the
directory's own entry and PIM's note "... outside of PIM", or PIM's "requested" and "completed" - a few minutes
apart (Microsoft documents none of it); entries of two pairs, or of a name of neither, are two
decisions however close they lie. One assignment is one alert, also when its two entries lie either side of midnight;
what is hashed cannot make two decisions one, and the window is counted both ways from the decision's first entry.
(The entries are shaped as Microsoft logs them; all data is invented.)"""
from datetime import datetime, timezone

import pytest

from radar.alerts import REOPENED_FIELD, AlertCenter
from radar.plugins import directory_audit as da
from radar.store import Store

from test_audit_watch_gaps import ADMIN, Watch, entry
from test_one_assignment_once import SP2, directory_entry, pim_entry, role_alert

GA = "Global Administrator"


def back(ac, found):
    """The alerts that come back for an entry they did not hold (not for a higher rating)."""
    return [a.id for a in ac.ingest("directory_audit", found) if REOPENED_FIELD in a.fields]


def marks(*entries):
    return list(da.decide(list(entries), []).marks.values())


# ------------------------------------------------------------------------------------------ the pairs Microsoft writes
def test_a_role_given_directly_and_then_given_again_through_pim_are_two_decisions(tmp_path):
    # given directly (the directory's entry and PIM's "outside of PIM" note, both by the admin), then - after a removal -
    # given again through PIM by the same admin ("requested" and "completed"). The directory's entry of an assignment
    # made in PIM is PIM's own, so the admin's "Add member to role" is no line of the PIM decision: the second
    # assignment brings the dismissed alert back.
    watch, ac = Watch(tmp_path), AlertCenter(Store(":memory:"))
    direct = [directory_entry(1, GA, minute=5), pim_entry(2, GA, minute=6)]
    alert = role_alert(ac.ingest("directory_audit", watch.scan(*direct)))
    ac.dismiss([alert.id])
    again = [pim_entry(3, GA, minute=12, activity="Add member to role in PIM requested (permanent)"),
             pim_entry(4, GA, minute=12, activity="Add member to role in PIM completed (permanent)")]
    assert back(ac, watch.scan(*direct, *again)) == [alert.id]


def test_each_pair_is_one_decision_and_a_name_of_neither_is_one_of_its_own():
    direct = (directory_entry(1, GA, minute=5), pim_entry(2, GA, minute=6))
    through_pim = (pim_entry(3, GA, minute=5, activity="Add member to role in PIM requested (permanent)"),
                   pim_entry(4, GA, minute=5, activity="Add member to role in PIM completed (permanent)"))
    assert len(set(marks(*direct))) == 1 and len(set(marks(*through_pim))) == 1
    unknown = pim_entry(5, GA, minute=6, activity="Add member to role by a way Microsoft adds one day")
    assert len(set(marks(direct[0], unknown))) == 2


def test_a_dismissed_role_alert_comes_back_for_an_assignment_read_out_of_order(tmp_path):
    # a script gave fifty applications a role (11:00-11:49); the alert is dismissed. The next scan reads them again
    # (overlap) and one assignment Microsoft delivered late, of 10:30 and rated the same: it is among the finding's
    # evidence, behind fifty newer rows - the alert store sees a decision it did not hold
    watch, ac = Watch(tmp_path), AlertCenter(Store(":memory:"))
    batch = [{**directory_entry(100 + i, "Directory Readers", sp=f"aaaaaaaa-0000-4000-8000-{i:012d}", name=f"svc{i}"),
              "activityDateTime": f"2026-11-03T11:{i:02d}:00Z"} for i in range(50)]
    alert = role_alert(ac.ingest("directory_audit", watch.scan(*batch)))
    ac.dismiss([alert.id])
    late = {**directory_entry(999, "Directory Readers", sp=SP2, name="svc-other"),
            "activityDateTime": "2026-11-03T10:30:00Z"}
    found = role_alert(watch.scan(*batch, late))
    assert found.evidence[0]["Audit ID"] == late["id"] and len(found.evidence) == 50
    assert back(ac, [found]) == [alert.id] and "svc-other" in ac.get(alert.id).fields[REOPENED_FIELD]
    ac.dismiss([alert.id])
    assert back(ac, watch.scan(*batch, late)) == []                               # read again: nothing more
    # ... and PIM's note of an assignment the alert holds, read late, brings nothing back either
    note = {**pim_entry(1000, "Directory Readers", sp=SP2, name="svc-other"), "activityDateTime": "2026-11-03T10:31:00Z"}
    assert back(ac, watch.scan(*batch, note)) == [] and ac.get(alert.id).status == "dismissed"


# ---------------------------------------------------------------------------------------------- what is hashed
def test_a_separator_in_a_role_name_does_not_make_two_decisions_one():
    # a tenant-wide assignment of a custom role named "Scoped|Global Administrator" and an assignment of Global
    # Administrator within an administrative unit, joined with "|", read the same
    scoped = directory_entry(1, GA, minute=5, activity="Add scoped member to role")
    custom = pim_entry(2, "Scoped|Global Administrator", minute=6)
    assert len(set(marks(scoped, custom))) == 2


def test_a_group_that_got_a_role_is_who_got_it():
    def to_group(i, gid, minute):
        return entry(i, "Add member to role", minute=minute, targets=[
            {"type": "Group", "id": gid, "displayName": "Tier0 Admins", "modifiedProperties": [
                {"displayName": "Role.DisplayName", "newValue": f'"{GA}"'}]},
            {"type": "Role", "id": "r", "displayName": None, "modifiedProperties": []}])
    one, other = to_group(1, "g1", 5), to_group(2, "g2", 6)
    assert da._decision(one) and da._decision(one) != da._decision(other)
    assert len(set(marks(one, other))) == 2


# ------------------------------------------------------------------------------------------------- the window
def test_the_window_is_counted_both_ways_from_the_decisions_first_entry(tmp_path):
    # PIM's note is read first; the directory's entry 25 minutes before it comes with a later scan: no line of it
    watch, ac = Watch(tmp_path), AlertCenter(Store(":memory:"))
    note = pim_entry(2, GA, minute=30)
    alert = role_alert(ac.ingest("directory_audit", watch.scan(note)))
    ac.dismiss([alert.id])
    assert back(ac, watch.scan(note, directory_entry(1, GA, minute=5))) == [alert.id]
    assert len(set(marks(note, directory_entry(1, GA, minute=5)))) == 2
    assert len(set(marks(note, directory_entry(1, GA, minute=25)))) == 1


# --------------------------------------------------------------------------------------------------- midnight
def around_midnight():
    before = datetime(2026, 11, 3, 23, 59, 40).astimezone()           # (local midnight, where this PC stands)
    after = datetime(2026, 11, 4, 0, 0, 20).astimezone()
    first = {**directory_entry(1, GA), "activityDateTime": before.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    echo = {**pim_entry(2, GA), "activityDateTime": after.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    return first, echo


def test_one_assignment_logged_across_midnight_is_one_alert(tmp_path):
    # the directory's entry a few seconds before local midnight, PIM's note a few seconds after: one decision
    first, echo = around_midnight()
    found = [f for f in Watch(tmp_path).scan(first, echo) if f.rule_id == "role_assignment"]
    assert len(found) == 1, [f.key for f in found]
    assert len(found[0].evidence) == 2 and found[0].title == f"Admin role assigned by {ADMIN}: {GA} for svc-reporting (application)"


def test_the_note_after_midnight_read_by_the_next_scan_goes_to_the_alert_of_the_first_entry(tmp_path):
    watch, ac = Watch(tmp_path), AlertCenter(Store(":memory:"))
    first, echo = around_midnight()
    alert = role_alert(ac.ingest("directory_audit", watch.scan(first)))
    ac.dismiss([alert.id])
    later = [f for f in watch.scan(first, echo) if f.rule_id == "role_assignment"]
    assert [f.key for f in later] == [alert.key]
    assert ac.ingest("directory_audit", later) == [] and len(ac.get(alert.id).evidence) == 2


def test_an_entry_whose_decision_is_no_longer_kept_stays_on_its_own_day(tmp_path, monkeypatch):
    # of each day the latest DECISIONS_KEPT decisions are kept: PIM's note after midnight of a decision let go has no
    # decision's day to go to - it is the alert of its own day, as the entry before midnight is of its own
    monkeypatch.setattr(da, "DECISIONS_KEPT", 1)
    first, echo = around_midnight()
    later = {**directory_entry(3, "Directory Readers", sp=SP2, name="svc-other"),
             "activityDateTime": first["activityDateTime"].replace(":40Z", ":50Z")}   # the day's latest decision
    found = [f for f in Watch(tmp_path).scan(first, later, echo) if f.rule_id == "role_assignment"]
    by_day = {f.key.rsplit("|", 1)[1]: sorted(row["Audit ID"] for row in f.evidence) for f in found}
    days = [f"{da.parse_time(e['activityDateTime']).astimezone():%Y-%m-%d}" for e in (first, echo)]
    assert by_day == {days[0]: [first["id"], later["id"]], days[1]: [echo["id"]]}


def test_another_role_given_after_midnight_is_the_next_days(tmp_path):
    first, echo = around_midnight()
    other = {**pim_entry(3, "Directory Readers"), "activityDateTime": echo["activityDateTime"]}
    found = [f for f in Watch(tmp_path).scan(first, other) if f.rule_id == "role_assignment"]
    assert len(found) == 2


# ------------------------------------------------------------------- the same decision, whichever entry was read first
def test_a_pim_note_is_paired_with_its_own_assignment_whichever_was_read_first(tmp_path):
    # Security Administrator given to the same application twice: 10:13 (+ PIM's note 10:15) and 10:28 (+ note 10:29).
    # The 10:13 pair is read late, after 10:28: its note joins the decision nearest in time, not the first kept
    first, its_note = directory_entry(8, "Security Administrator", minute=13), pim_entry(9, "Security Administrator", minute=15)
    again, again_note = directory_entry(12, "Security Administrator", minute=28), pim_entry(13, "Security Administrator", minute=29)
    whole = role_alert(Watch(tmp_path / "one").scan(first, its_note, again, again_note))
    assert whole.title.startswith(f"2 admin role assignments by {ADMIN}")
    watch, ac = Watch(tmp_path / "two"), AlertCenter(Store(":memory:"))
    alert = role_alert(ac.ingest("directory_audit", watch.scan(again)))
    ac.ingest("directory_audit", watch.scan(first, its_note, again))               # (a new decision: the 10:13 one)
    assert ac.get(alert.id).title.startswith(f"2 admin role assignments by {ADMIN}")
    ac.dismiss([alert.id])
    found = role_alert(watch.scan(first, its_note, again, again_note))                   # the overlap, and the note
    assert found.title == whole.title, found.title
    assert ac.ingest("directory_audit", [found]) == [] and ac.get(alert.id).status == "dismissed"


def test_the_second_entry_of_a_decision_left_out_of_the_evidence_brings_nothing_back(tmp_path):
    # a script gives 60 applications a role in one scan window: the finding carries the newest 50 rows. Dismissed; the
    # next scan reads PIM's note of the first assignment - a decision RADAR knows, of which the alert holds no row
    watch, ac = Watch(tmp_path), AlertCenter(Store(":memory:"))
    batch = [directory_entry(i, "Directory Readers", sp=f"aaaaaaaa-0000-4000-8000-{i:012d}", name=f"svc{i}", minute=i)
             for i in range(da.EVIDENCE_ROWS + 10)]
    alert = role_alert(ac.ingest("directory_audit", watch.scan(*batch)))
    ac.dismiss([alert.id])
    note = pim_entry(100, "Directory Readers", sp=f"aaaaaaaa-0000-4000-8000-{0:012d}", name="svc0", minute=1)
    found = role_alert(watch.scan(note))
    assert found.title.startswith(f"{da.EVIDENCE_ROWS + 10} admin role assignments")          # known: not counted again
    assert ac.ingest("directory_audit", [found]) == [] and ac.get(alert.id).status == "dismissed"
    # ... a new decision still brings it back
    other = directory_entry(200, "Directory Readers", sp="aaaaaaaa-0000-4000-8000-0000000009ff", name="svc-new", minute=59)
    assert back(ac, watch.scan(other)) == [alert.id]


def test_an_entry_that_names_no_role_is_told_by_the_alert_it_rates(tmp_path):
    # an eligibility for Reader (45), and an "Add member to role" that names no role (55): the title and summary tell
    # of both - the score is the assignment's
    from test_audit_watch_gaps import role, user
    eligible = entry(1, "Add eligible member to role in PIM completed (permanent)", minute=5,
                     targets=[role("Reader"), user("anna@contoso.com")])
    no_role = entry(2, "Add member to role", minute=6, targets=[user("ben@contoso.com")])
    f = role_alert(Watch(tmp_path).scan(eligible, no_role))
    assert f.score == 55 and f.title.startswith(f"2 admin role assignments by {ADMIN}")
    assert "a role the log does not name for ben@contoso.com" in f.summary
    assert f.fields["Roles"] == "Reader"


def test_pairing_a_thousand_entries_takes_no_longer_than_reading_them(tmp_path):
    import time
    entries = [directory_entry(i, "Directory Readers", sp=f"aaaaaaaa-0000-4000-8000-{i:012d}", name=f"svc{i}",
                               minute=i % 60) for i in range(2000)]
    began = time.perf_counter()
    assert len(set(da.decide(entries, []).marks.values())) == 2000
    assert time.perf_counter() - began < 2                                    # (each entry looked up, not every pair)



# ------------------------------------------------------------------ the window of one decision, and a day of too many
@pytest.mark.parametrize("minutes, decisions", [(15, 1), (16, 2)])
def test_two_entries_of_one_assignment_are_one_decision_within_fifteen_minutes(tmp_path, minutes, decisions):
    found = role_alert(Watch(tmp_path).scan(directory_entry(1, "Directory Readers", minute=5),
                                            pim_entry(2, "Directory Readers", minute=5 + minutes)))
    assert found.title.startswith("Admin role assigned by" if decisions == 1 else "2 admin role assignments"), \
        found.title


def logged_at(e, hh, mm, ss=0):
    return {**e, "activityDateTime": f"2026-11-03T{hh:02d}:{mm:02d}:{ss:02d}Z"}


def a_day_of(n):
    """``n`` assignments of Reader, each to an application of its own, one a second from 10:00:00 on."""
    return [logged_at(directory_entry(10 + i, "Reader", sp=f"aaaaaaaa-0000-4000-8000-{i:012d}", name=f"svc{i}"),
                      10, i // 60, i % 60) for i in range(n)]


def test_a_day_keeps_its_latest_300_decisions_and_where_they_begin():
    seen, cuts = [], {}
    da.decide(a_day_of(300), seen, cuts)
    assert len(seen) == 300 and cuts == {}                               # (300: none let go)
    many = a_day_of(301)
    seen, cuts = [], {}
    da.decide(many, seen, cuts)
    day = f"{da.parse_time(many[0]['activityDateTime']).astimezone():%Y-%m-%d}"
    assert len(seen) == 300 and cuts == {day: (da.parse_time(many[1]["activityDateTime"]), da._entry_id(many[1]))}
    assert [id(a) for a in many[:1]] == list(da.decide(many[:1], seen, cuts).beyond)   # the first: counted already
    second = da.decide(many[1:2], seen, cuts)
    assert not second.beyond and not second.new                          # the second: known


def test_an_assignment_let_go_with_a_day_of_too_many_is_no_row_again(tmp_path):
    watch = Watch(tmp_path)
    batch = [directory_entry(i, "Directory Readers", sp=f"aaaaaaaa-0000-4000-8000-{i:012d}", name=f"svc{i}",
                             minute=i % 60) for i in range(da.DECISIONS_KEPT + 50)]
    role_alert(watch.scan(*batch))
    again = [f for f in watch.scan(batch[0]) if f.rule_id == "role_assignment"]
    assert again == [], [(f.title, [r["Audit ID"] for r in f.evidence]) for f in again]


def _day_of_too_many(tmp_path):
    """A script assigns more roles in a day than are kept: the earliest (10:00:00, the directory's entry) is let go,
    its alert dismissed."""
    watch, ac = Watch(tmp_path), AlertCenter(Store(":memory:"))
    first = logged_at(directory_entry(1, "Directory Readers"), 10, 0)
    others = [logged_at(directory_entry(10 + i, "Reader", sp=f"aaaaaaaa-0000-4000-8000-{i:012d}", name=f"svc{i}"),
                        10, 1 + i * 28 // da.DECISIONS_KEPT, (i * 7) % 60) for i in range(da.DECISIONS_KEPT)]
    alert = role_alert(ac.ingest("directory_audit", watch.scan(first, *others)))
    ac.dismiss([alert.id])
    return watch, ac, first, others


def test_the_late_second_entry_of_an_assignment_let_go_with_a_day_of_too_many_brings_nothing_back(tmp_path):
    """PIM's note of the assignment let go (10:10:00, delivered late) lies after where the kept decisions begin: a line
    of a decision counted already, not a new one (release notes: "One role assignment brings a dismissed alert back
    once ... in whatever order the entries are read")."""
    watch, ac, first, others = _day_of_too_many(tmp_path)
    note = logged_at(pim_entry(2, "Directory Readers"), 10, 10)
    back = ac.ingest("directory_audit", watch.scan(first, *others, note))
    assert back == [], [a.fields.get(REOPENED_FIELD, "")[:160] for a in back]


@pytest.mark.parametrize("role_name, activity", [("Directory Readers", "Add member to role"),
                                                 ("Global Administrator", "Add member to role outside of PIM "
                                                                          "(permanent)")],
                         ids=["the same role again", "another role"])
def test_a_new_assignment_just_after_where_the_kept_decisions_begin_brings_a_dismissed_alert_back(tmp_path, role_name,
                                                                                               activity):
    # (the same role to the same application again, logged as the first was: another decision, not its line)
    watch, ac, first, others = _day_of_too_many(tmp_path)
    given = logged_at(directory_entry(3, role_name, activity=activity), 10, 5) \
        if activity == "Add member to role" else logged_at(pim_entry(3, role_name, activity=activity), 10, 5)
    back = ac.ingest("directory_audit", watch.scan(first, *others, given))
    assert len(back) == 1 and REOPENED_FIELD in back[0].fields
