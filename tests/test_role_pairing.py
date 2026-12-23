"""Role assignment and PIM role settings alerts and what the scans keep of them (directory_audit): each the same
however the day's entries fall across scans and whichever is read first - and nothing read again is new. (The entries
are shaped as Microsoft logs them; example data only.)"""
import itertools
import json
import logging
from datetime import datetime, timedelta, timezone

import pytest

from radar import quiet as quiet_rules
from radar.alerts import REOPENED_FIELD, AlertCenter
from radar.plugins import directory_audit as da
from radar.store import Store

from test_audit_watch_gaps import ADMIN, Watch, entry, user
from test_one_assignment_once import directory_entry, pim_entry, role_alert
from test_role_settings import RULES, setting

HOSTILE = "203.0.113.9"
ELSEWHERE = "198.51.100.7"
SEC = "Security Administrator"


@pytest.fixture
def attacker_address(monkeypatch):
    monkeypatch.setattr(da.DirectoryAuditPlugin, "_attacker_addresses",
                        staticmethod(lambda ctx, now: {HOSTILE: "a password spray on contoso.com"}))


def from_address(e, ip):
    e = json.loads(json.dumps(e))
    e["initiatedBy"]["user"]["ipAddress"] = ip
    return e


def of_rule(found, rule_id):
    return next(f for f in found if f.rule_id == rule_id)


def at(e, hh, mm, ss=0):
    return {**e, "activityDateTime": f"2026-11-03T{hh:02d}:{mm:02d}:{ss:02d}Z"}


# ------------------------------------------------------------------------------------------------------------------
# a settings day kept without its first time (let go of as damaged): a later scan that reads a known attacker address
# of that actor and day rates the day again from what was kept - and never ends the scan
def test_a_settings_day_without_its_first_time_does_not_end_the_scan_when_an_attacker_address_follows(
        tmp_path, attacker_address):
    watch = Watch(tmp_path)
    watch.scan(from_address(setting(1, "Reader", RULES, minute=5), ELSEWHERE))
    kept = watch.state.get("role_settings")
    next(iter(kept.values()))["first"] = "not a time"                          # damaged: let go of, said once
    watch.state.set("role_settings", kept)
    later = from_address(entry(2, "Update user", minute=50, targets=[user("ben@contoso.com")]), HOSTILE)
    found = watch.scan(later)
    assert of_rule(found, "role_settings").score == 55 + da.ATTACKER_ADDRESS_POINTS


# ------------------------------------------------------------------------------------------------------------------
# more than DECISIONS_KEPT role decisions of one actor inside the 30-minute overlap: the latest are kept by their
# time, and where they begin - a decision let go of and read again is counted already, never new
def test_reading_a_burst_of_more_role_decisions_than_are_kept_again_brings_nothing_back(tmp_path):
    watch, ac = Watch(tmp_path), AlertCenter(Store(":memory:"))
    n = da.DECISIONS_KEPT + 100
    burst = [at(directory_entry(i, "Directory Readers", sp=f"aaaaaaaa-0000-4000-8000-{i:012d}", name=f"svc{i}"),
                10, i * 25 // n, (i * 25 * 60 // n) % 60) for i in range(n)]
    alert = role_alert(ac.ingest("directory_audit", watch.scan(*burst)))
    ac.dismiss([alert.id])
    came_back = []
    for _ in range(3):                                                         # the overlap reads the burst again
        popped = ac.ingest("directory_audit", watch.scan(*burst))
        came_back += [a.fields.get(REOPENED_FIELD, "")[:80] for a in popped]
        ac.dismiss([a.id for a in popped])
    assert came_back == [], came_back


# the same for a settings script: more than SETTINGS_JUDGED changes of the rules inside the overlap
def test_reading_a_burst_of_more_rule_changes_than_are_judged_again_brings_nothing_back(tmp_path):
    watch, ac = Watch(tmp_path), AlertCenter(Store(":memory:"))
    n = da.SETTINGS_JUDGED + 300
    burst = [at(setting(i, f"Role {i}", RULES), 10, i * 25 // n, (i * 25 * 60 // n) % 60) for i in range(n)]
    alert = of_rule(ac.ingest("directory_audit", watch.scan(*burst)), "role_settings")
    ac.dismiss([alert.id])
    popped = ac.ingest("directory_audit", watch.scan(*burst))
    assert popped == [], [a.fields.get(REOPENED_FIELD, "")[:80] for a in popped]


# ------------------------------------------------------------------------------------------------------------------
# the pairing is the same however the entries fall across scans. Security Administrator given to the same
# application twice, 16 minutes apart (given, removed, given again), each logged as Microsoft does: the directory's
# entry and PIM's note a minute or two later; the directory's entry of the first assignment comes late. One scan
# of the day: 2.
def two_assignments():
    first, first_note = directory_entry(1, SEC, minute=8), pim_entry(2, SEC, minute=10)
    again, again_note = directory_entry(3, SEC, minute=24), pim_entry(4, SEC, minute=25)
    return first, first_note, again, again_note


def test_two_assignments_read_out_of_order_are_counted_as_one_scan_counts_them(tmp_path):
    first, first_note, again, again_note = two_assignments()
    whole = role_alert(Watch(tmp_path / "one").scan(first, first_note, again, again_note))
    assert whole.title.startswith(f"2 admin role assignments by {ADMIN}")
    watch = Watch(tmp_path / "two")
    watch.scan(first_note, again, again_note)
    later = role_alert(watch.scan(first, first_note, again, again_note))       # the late entry, and the overlap
    assert later.title == whole.title, later.title


def test_the_late_entry_of_an_assignment_the_alert_holds_brings_nothing_back(tmp_path):
    # ... and the late directory entry of the assignment whose note the dismissed alert holds is no new decision
    first, first_note, again, again_note = two_assignments()
    watch, ac = Watch(tmp_path), AlertCenter(Store(":memory:"))
    alert = role_alert(ac.ingest("directory_audit", watch.scan(first_note, again, again_note)))
    ac.dismiss([alert.id])
    popped = ac.ingest("directory_audit", watch.scan(first, first_note, again, again_note))
    assert popped == [], [a.fields.get(REOPENED_FIELD) for a in popped]


def test_a_new_assignment_is_not_swallowed_by_two_waiting_halves(tmp_path):
    # three assignments of the role to the application (10:00, 10:10, 10:19), each a pair a minute apart. Scan 1
    # reads the 10:00 entry and the 10:20 note (their partners come late); dismissed. Scan 2 reads the 10:10
    # assignment - both its entries: a new assignment, and the alert comes back
    a, a_note = directory_entry(1, SEC, minute=0), pim_entry(2, SEC, minute=1)
    x, x_note = directory_entry(3, SEC, minute=10), pim_entry(4, SEC, minute=11)
    b, b_note = directory_entry(5, SEC, minute=19), pim_entry(6, SEC, minute=20)
    whole = role_alert(Watch(tmp_path / "one").scan(a, a_note, x, x_note, b, b_note))
    assert whole.title.startswith(f"3 admin role assignments by {ADMIN}")
    watch, ac = Watch(tmp_path / "two"), AlertCenter(Store(":memory:"))
    alert = role_alert(ac.ingest("directory_audit", watch.scan(a, b_note)))
    ac.dismiss([alert.id])
    popped = ac.ingest("directory_audit", watch.scan(a, b_note, x, x_note))
    assert [p.id for p in popped] == [alert.id], ac.get(alert.id).title     # back: a new assignment


def test_every_split_of_the_two_assignments_over_two_scans_gives_what_one_scan_gives(tmp_path):
    # each of the four entries read by the first or the second scan
    entries = two_assignments()
    whole = role_alert(Watch(tmp_path / "one").scan(*entries)).title
    wrong = []
    for n, split in enumerate(itertools.product((0, 1), repeat=len(entries))):
        watch = Watch(tmp_path / f"s{n}")
        shown = None
        for scan in ([e for e, s in zip(entries, split) if s == k] for k in (0, 1)):
            if scan:
                f = role_alert(watch.scan(*scan))
                shown = f if shown is None or f.score >= shown.score else shown
        if shown.title != whole:
            wrong.append((split, shown.title[:28]))
    assert wrong == [], wrong


# ------------------------------------------------------------------------------------------------------------------
# one assignment logged across local midnight (directory entry 23:59:40, PIM's note 00:00:20) is the alert of the
# first day, whichever entry is read first
def test_one_assignment_across_midnight_is_the_first_days_alert_whichever_entry_is_read_first(tmp_path):
    before = datetime(2026, 11, 3, 23, 59, 40).astimezone()
    after = datetime(2026, 11, 4, 0, 0, 20).astimezone()
    first = {**directory_entry(1, SEC), "activityDateTime": before.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    echo = {**pim_entry(2, SEC), "activityDateTime": after.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    whole = [f.key for f in Watch(tmp_path / "one").scan(first, echo) if f.rule_id == "role_assignment"]
    watch = Watch(tmp_path / "two")
    watch.scan(echo)
    later = [f.key for f in watch.scan(first, echo) if f.rule_id == "role_assignment"]
    assert later == whole, (later, whole)


# ------------------------------------------------------------------------------------------------------------------
# a day whose PIM settings changes stay with the role assignments' alert (the day of the update): the count of the
# roles whose settings were changed is the day's, however the scans fell. One scan of the day: 21.
def test_the_settings_count_of_a_continued_day_is_the_days_however_the_scans_fell(tmp_path):
    changes = [setting(i, f"Role {i:02d}", RULES, minute=i) for i in range(20)]
    given, late = directory_entry(100, "Reader", minute=1), setting(50, "Role 50", RULES, minute=45)
    one = Watch(tmp_path / "one")
    one.state.set("checkpoint", "2026-11-03T10:30:00+00:00")                   # the bookmark the release before left
    whole = role_alert(one.scan(given, *changes, late))
    assert "Also changed the PIM settings of 21 roles" in whole.summary
    watch = Watch(tmp_path / "two")
    watch.state.set("checkpoint", "2026-11-03T10:30:00+00:00")
    first = role_alert(watch.scan(given, *changes))
    later = role_alert(watch.scan(late))
    assert later.score == first.score                                           # (the store keeps the later text)
    assert later.summary == whole.summary, later.summary[:90]


# ------------------------------------------------------------------------------------------------------------------
# the finding rebuilt from what was kept (a known attacker address read after the day's last role change) is about
# what one scan of the day is about - the applications the roles were given to too: a switch-off made for the
# application at the alert's level keeps it quiet
def test_the_rebuilt_role_finding_is_about_what_one_scan_of_the_day_is_about(tmp_path, attacker_address):
    given = from_address(directory_entry(1, "Global Administrator", minute=5), ELSEWHERE)   # to svc-reporting
    later = from_address(entry(2, "Update user", minute=50, targets=[user("ben@contoso.com")]), HOSTILE)
    whole = role_alert(Watch(tmp_path / "one").scan(given, later))
    watch, ac = Watch(tmp_path / "two"), AlertCenter(Store(":memory:"))
    alert = role_alert(ac.ingest("directory_audit", watch.scan(given)))
    assert "app:svc-reporting" in alert.subjects and alert.score == 80
    now = datetime.now(timezone.utc)
    off = quiet_rules.Quiet("role_assignment", "app:svc-reporting", now + timedelta(days=30), int(alert.severity), now,
                            alert.title)
    ac.dismiss([alert.id])
    rebuilt = role_alert(watch.scan(later))
    assert rebuilt.score == whole.score == 100
    popped = ac.ingest("directory_audit", [rebuilt], quiet=[off])
    assert sorted(rebuilt.subjects) == sorted(whole.subjects), (rebuilt.subjects, whole.subjects)
    assert popped == [], "switched off for the application at High - and came up"


# ------------------------------------------------------------------------------------------------------------------
# at random: assignments of one role to one application (the pairing has to choose), some logged by one entry only,
# some across local midnight, changes of PIM settings on the day of the update; the day split over scans at random,
# each scan's entries newest first (as Graph lists them) - and a last scan that reads all of them again (the overlap):
# what is told is what one scan of the day tells, no settings change of that day is an alert of its own
def _stamp(at):
    return at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@pytest.mark.parametrize("seed", range(40))
def test_any_split_and_order_of_a_days_assignments_tells_what_one_scan_tells(tmp_path, seed):
    import random
    rng = random.Random(seed)
    base = datetime(2026, 11, 3, 23, 48).astimezone() if rng.random() < .5 else datetime(2026, 11, 3, 10, 0,
                                                                                         tzinfo=timezone.utc)
    entries, n = [], 0
    for _ in range(rng.randint(1, 5)):
        at = base + timedelta(minutes=rng.randint(0, 25), seconds=rng.randint(0, 59))
        n += 1
        entries.append({**directory_entry(n, SEC), "activityDateTime": _stamp(at)})
        if rng.random() < .8:
            n += 1
            entries.append({**pim_entry(n, SEC), "activityDateTime": _stamp(at + timedelta(seconds=rng.randint(5, 110)))})
    line = base - timedelta(minutes=1)                                      # the bookmark the release before left
    for _ in range(rng.randint(0, 3)):
        n += 1
        entries.append({**setting(n, f"Role {n}", RULES), "activityDateTime": _stamp(
            line + timedelta(minutes=rng.randint(-60, 0) if rng.random() < .5 else rng.randint(1, 9)))})

    def watch(name):
        w = Watch(tmp_path / name)
        w.state.set("checkpoint", line.astimezone(timezone.utc).isoformat())
        return w
    one = {f.key: f for f in watch("one").scan(*entries) if f.rule_id == "role_assignment"}
    parts, scans = watch("parts"), [[] for _ in range(rng.randint(2, 4))]
    for e in entries:
        scans[rng.randrange(len(scans))].append(e)
    told_day = f"{line.astimezone():%Y-%m-%d}"
    for s in [s for s in scans if s] + [entries]:
        found = parts.scan(*sorted(s, key=lambda e: e["activityDateTime"], reverse=True))
        assert not [f.key for f in found if f.rule_id == "role_settings" and f.key.endswith(told_day)]
    last = {f.key: f for f in found if f.rule_id == "role_assignment"}
    assert sorted(last) == sorted(one)
    for key, f in one.items():
        assert (last[key].title, last[key].score, last[key].summary) == (f.title, f.score, f.summary), key
