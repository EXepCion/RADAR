"""What the role checks keep from one scan to the next - the decisions, what a role alert told, what was done to which
role's settings: read in whatever shape it is found (what cannot be read counts as not kept, and only that), kept as
long as an entry of its day can still be read, bounded with a count that stays true - and the day's rating: the worst
of its changes, and apart from it whether any of them was made from a known attacker address. However the day's
entries fall across scans, the alert is rated and told as one scan of the whole day would. (The entries are shaped as
Microsoft logs them; all data is invented.)"""
import json
import logging
import random
from datetime import date, timedelta

import pytest

from radar.alerts import AlertCenter
from radar.plugin_api import PluginState, Severity
from radar.plugins import directory_audit as da
from radar.store import Store

from test_audit_watch_gaps import ADMIN, Watch, entry, role, user
from test_one_assignment_once import SP2, directory_entry, pim_entry, role_alert
from test_role_settings import NEW, NOTICE, RULES, SUB, setting

GA = "Global Administrator"
HOSTILE = "203.0.113.9"      # an address the sign-in checks proved to be an attacker's
PHISHED = "203.0.113.77"     # ... and another one
ELSEWHERE = "198.51.100.7"


def from_address(e, ip):
    e = json.loads(json.dumps(e))
    e["initiatedBy"]["user"]["ipAddress"] = ip
    return e


def settings_alert(found):
    return next(a for a in found if a.rule_id == "role_settings")


def local_day(utc):
    """The day an entry of this time is counted on (where this PC stands)."""
    return f"{da.parse_time(utc).astimezone():%Y-%m-%d}"


DAY = local_day("2026-11-03T10:05:00Z")


def on(e, day, hm="10:05"):
    return {**e, "id": f"{e['id']}-{day}", "activityDateTime": f"{day}T{hm}:00Z"}


def attacker_lines(factors):
    return sum("known attacker address" in t for _p, t in factors)


@pytest.fixture
def attacker_address(monkeypatch):
    monkeypatch.setattr(da.DirectoryAuditPlugin, "_attacker_addresses",
                        staticmethod(lambda ctx, now: {HOSTILE: "a password spray on contoso.com"}))


def of_rule(found, rule_id):
    return next(f for f in found if f.rule_id == rule_id)


# ------------------------------------------------------ the day's worst rating, and once a known attacker address
def test_a_role_alert_rated_up_for_an_attacker_address_tells_of_the_days_later_assignment(tmp_path, attacker_address):
    # the alert store keeps the title and summary of the finding rated highest: a later finding of the day is rated as
    # high as the alert - the points for the known attacker address included - and tells of the whole day
    watch, ac = Watch(tmp_path), AlertCenter(Store(":memory:"))
    first = from_address(directory_entry(1, "Directory Readers", minute=5), HOSTILE)
    alert = role_alert(ac.ingest("directory_audit", watch.scan(first)))
    assert alert.score == 55 + da.ATTACKER_ADDRESS_POINTS
    ac.dismiss([alert.id])
    later = from_address(directory_entry(2, "Reader", sp=SP2, name="svc-other", minute=50), ELSEWHERE)
    found = role_alert(watch.scan(later))
    assert found.score == alert.score and attacker_lines(found.factors) == 1      # the score with its reasons
    ac.ingest("directory_audit", [found])
    held = ac.get(alert.id)
    assert held.status == "active" and len(held.evidence) == 2                  # back, for the second assignment
    assert held.title.startswith("2 admin role assignments") and "made 2 role assignments" in held.summary, \
        (held.title, held.summary)


def test_the_points_for_an_attacker_address_are_not_added_twice(tmp_path, attacker_address):
    watch = Watch(tmp_path)
    first = from_address(directory_entry(1, "Directory Readers", minute=5), HOSTILE)
    rated = role_alert(watch.scan(first)).score
    again = role_alert(watch.scan(first, from_address(directory_entry(2, "Reader", sp=SP2, minute=9), ELSEWHERE)))
    assert again.score == rated and attacker_lines(again.factors) == 1


def test_a_settings_alert_that_came_back_for_a_change_of_the_rules_says_so_after_an_attacker_address(
        tmp_path, attacker_address):
    watch, ac = Watch(tmp_path), AlertCenter(Store(":memory:"))
    alert = settings_alert(ac.ingest("directory_audit",
                                     watch.scan(from_address(setting(1, "Reader", NOTICE, minute=5), HOSTILE))))
    ac.dismiss([alert.id])
    ac.ingest("directory_audit", watch.scan(from_address(setting(2, "Contributor", RULES, minute=50), ELSEWHERE)))
    held = ac.get(alert.id)
    assert held.status == "active"                                              # back for the change of the rules ...
    assert "with changes to other settings" in held.summary and "Approval no longer required" in held.summary, \
        held.summary                                                            # ... and it says so


def test_a_settings_finding_rated_lower_later_that_day_carries_the_rating_and_its_reasons(tmp_path):
    watch = Watch(tmp_path)
    first = settings_alert(watch.scan(setting(1, "Owner", RULES, minute=5)))   # a role that can hand out access
    later = settings_alert(watch.scan(setting(2, "Reader", minute=40)))        # a first set-up: Low on its own
    assert later.score == first.score == 70 and later.severity == first.severity
    assert [tuple(x) for x in later.factors] == [tuple(x) for x in first.factors]


def test_a_change_of_the_rules_after_an_attacker_address_is_rated_as_one_scan_rates_the_day(tmp_path, attacker_address):
    # the admin acts from a known attacker address (notifications, 30 + 30); an hour later - a scan whose window no
    # longer holds that entry - the same admin changes a role's rules from another address (55). The day is 55 + 30 =
    # 85, High, with the reasons of the change of the rules its summary quotes - read in one scan or in two
    noticed = from_address(setting(1, "Reader", NOTICE, minute=5), HOSTILE)
    changed = from_address(setting(2, "Contributor", RULES, minute=50), ELSEWHERE)
    whole = of_rule(Watch(tmp_path / "one").scan(noticed, changed), "role_settings")
    assert (whole.score, whole.severity) == (85, Severity.HIGH)
    assert any("more than its notifications" in t for _p, t in whole.factors) and attacker_lines(whole.factors) == 1
    watch = Watch(tmp_path / "two")
    watch.scan(noticed)
    later = of_rule(watch.scan(changed), "role_settings")
    assert (later.score, later.severity) == (whole.score, whole.severity), (later.score, later.factors)
    assert later.factors == whole.factors


def test_an_attacker_address_after_a_worse_change_rates_the_day_and_brings_a_dismissed_alert_back(tmp_path,
                                                                                               attacker_address):
    # first: PIM set up the settings of a role that can hand out access (45, Medium) - dismissed. Later that day the
    # same admin acts from a known attacker address (a notification change, 30): the day is 45 + 30 = 75, High - read
    # in one scan or in two - and the dismissed alert comes back, rated worse
    owner = from_address(setting(1, "Owner", minute=5), ELSEWHERE)
    noticed = from_address(setting(2, "Reader", NOTICE, minute=50), HOSTILE)
    whole = of_rule(Watch(tmp_path / "one").scan(owner, noticed), "role_settings")
    assert (whole.score, whole.severity) == (75, Severity.HIGH)
    watch, ac = Watch(tmp_path / "two"), AlertCenter(Store(":memory:"))
    alert = of_rule(ac.ingest("directory_audit", watch.scan(owner)), "role_settings")
    assert alert.severity == Severity.MEDIUM
    ac.dismiss([alert.id])
    later = of_rule(watch.scan(noticed), "role_settings")
    assert (later.score, later.severity) == (whole.score, whole.severity), (later.score, later.factors)
    ac.ingest("directory_audit", [later])
    assert ac.get(alert.id).status == "active"


def test_the_attacker_points_of_a_role_day_are_not_lost_when_a_later_assignment_rates_higher(tmp_path,
                                                                                           attacker_address):
    # made eligible from a known attacker address (45 + 30); later that day Global Administrator given from another
    # address (80): the day is 80 + 30 = 100 with the address among its reasons - read in one scan or in two
    eligible = from_address(entry(1, "Add eligible member to role in PIM completed (permanent)", minute=5,
                                  targets=[role("Reader"), user("anna@contoso.com")]), HOSTILE)
    ga = from_address(entry(2, "Add member to role", minute=50,
                            targets=[role(GA), user("ben@contoso.com")]), ELSEWHERE)
    whole = of_rule(Watch(tmp_path / "one").scan(eligible, ga), "role_assignment")
    assert whole.score == 100 and attacker_lines(whole.factors) == 1
    watch = Watch(tmp_path / "two")
    watch.scan(eligible)
    later = of_rule(watch.scan(ga), "role_assignment")
    assert later.score == whole.score and attacker_lines(later.factors) == 1, (later.score, later.factors)
    assert later.factors == whole.factors


# ------------------------------------------------------ any split of a day over scans: what one scan of it gives
@pytest.fixture
def two_attacker_addresses(monkeypatch):
    monkeypatch.setattr(da.DirectoryAuditPlugin, "_attacker_addresses",
                        staticmethod(lambda ctx, now: {HOSTILE: "a password spray on contoso.com",
                                                       PHISHED: "a phishing proxy"}))


def a_day(rng):
    """One admin's day of settings changes and role assignments (each to its own receiver; some logged twice - the
    directory's entry and PIM's note a minute later), each made from a known attacker address or not."""
    out = []
    for i in range(rng.randint(1, 6)):
        name, scope = rng.choice([("Reader", SUB), ("Owner", SUB), ("Contributor", SUB), (GA, None)])
        out.append(setting(i, name, rng.choice([NEW, NOTICE, RULES, RULES + "Approvers removed."]), scope=scope,
                           minute=rng.randint(0, 59)))
    for k in range(rng.randint(1, 5)):
        given, minute, sp = rng.choice(["Directory Readers", "Reader", GA, "Security Administrator"]), \
            rng.randint(0, 58), f"aaaaaaaa-0000-4000-8000-{k:012d}"
        if rng.random() < 0.3:
            out.append(entry(100 + 2 * k, "Add eligible member to role in PIM completed (permanent)", minute=minute,
                             targets=[role(given), user(f"user{k}@contoso.com")]))
            continue
        out.append(directory_entry(100 + 2 * k, given, sp=sp, name=f"svc{k}", minute=minute))
        if rng.random() < 0.5:
            out.append(pim_entry(101 + 2 * k, given, sp=sp, name=f"svc{k}", minute=minute + 1))
    return [from_address(e, rng.choice([ELSEWHERE, ELSEWHERE, HOSTILE, PHISHED])) for e in out]


def in_portions(rng, entries):
    """The day read by a few scans, each entry by one of them or more (read again), in any order - the last one reads
    at least one entry of each alert again."""
    scans = [[] for _ in range(rng.randint(2, 5))]
    for e in entries:
        for n in rng.sample(range(len(scans)), rng.randint(1, len(scans))):
            scans[n].append(e)
    for settings in (True, False):
        if not any(is_setting(e) == settings for e in scans[-1]):
            scans[-1].append(rng.choice([e for e in entries if is_setting(e) == settings]))
    for scan in scans:
        rng.shuffle(scan)
    return [scan for scan in scans if scan]


def is_setting(e):
    return e["activityDisplayName"] == "Update role setting in PIM"


def told(f):
    return (f.score, f.severity, [tuple(x) for x in f.factors], f.title, f.summary, f.fields.get("Known attacker address"))


@pytest.mark.parametrize("seed", range(60))
def test_a_day_read_in_any_portions_is_rated_and_told_as_one_scan_of_it(tmp_path, two_attacker_addresses, seed):
    rng = random.Random(seed)
    day = a_day(rng)
    whole = Watch(tmp_path / "one").scan(*rng.sample(day, len(day)))
    watch = Watch(tmp_path / "parts")
    for scan in in_portions(rng, day):
        last = watch.scan(*scan)
    for rule_id, settings in (("role_settings", True), ("role_assignment", False)):
        one, parts = of_rule(whole, rule_id), of_rule(last, rule_id)
        assert told(parts) == told(one), (rule_id, told(parts), told(one))
        assert one.score == da._rated(one.factors) and one.severity == da.severity_for(one.score)
        # (wherever the admin acted from that day: an address named by an entry of the other alert counts too)
        hostile = {HOSTILE, PHISHED} & {e["initiatedBy"]["user"]["ipAddress"] for e in day}
        assert attacker_lines(one.factors) == (1 if hostile else 0)


def shown_after(scans, rule_ids=("role_settings", "role_assignment")):
    """What the alert store shows of each alert after the findings of ``scans``: the latest finding rated as high as
    the one before (it keeps the title, summary and fields of the highest)."""
    shown = {}
    for found in scans:
        for f in found:
            if f.rule_id in rule_ids and (f.key not in shown or f.score >= shown[f.key].score):
                shown[f.key] = f
    return {f.rule_id: f for f in shown.values()}


@pytest.mark.parametrize("seed", range(40))
def test_a_day_read_in_any_portions_and_an_attacker_address_read_after_it_is_told_as_one_scan_of_it(
        tmp_path, two_attacker_addresses, seed):
    # the same admin acts from a known attacker address after the day's last role change - an entry no check watches,
    # read by a scan that reads no role change of the day: the alerts are rated as one scan of the whole day rates them
    rng = random.Random(seed)
    day = a_day(rng)
    later = from_address(entry(500, "Update user", minute=59, targets=[user("ben@contoso.com")]),
                         rng.choice([HOSTILE, PHISHED]))
    whole = Watch(tmp_path / "one").scan(*rng.sample(day, len(day)), later)
    watch = Watch(tmp_path / "parts")
    found = [watch.scan(*scan) for scan in in_portions(rng, day)] + [watch.scan(later)]
    parts = shown_after(found)
    for rule_id in ("role_settings", "role_assignment"):
        one = of_rule(whole, rule_id)
        assert told(parts[rule_id]) == told(one), (rule_id, told(parts[rule_id]), told(one))
        assert attacker_lines(one.factors) == 1


@pytest.mark.parametrize("rule_id", ["role_assignment", "role_settings"])
def test_an_attacker_address_the_admin_acts_from_after_the_days_last_role_change_rates_the_alert(
        tmp_path, attacker_address, rule_id):
    # 10:05 a role given (or a role's rules changed) from an ordinary address; 10:50 the same admin changes a user from a
    # known attacker address. Read by two scans (the second no longer reads the 10:05 entry: it lies before its
    # overlap), the alert is what one scan of the day makes of it: 55 + 30 = 85, High - and back if it was dismissed
    change = (entry(1, "Add member to role", minute=5, targets=[role("Reader"), user("ben@contoso.com")])
              if rule_id == "role_assignment" else setting(1, "Reader", RULES, minute=5))
    change = from_address(change, ELSEWHERE)
    later = from_address(entry(2, "Update user", minute=50, targets=[user("ben@contoso.com")]), HOSTILE)
    whole = of_rule(Watch(tmp_path / "one").scan(change, later), rule_id)
    assert whole.score == 85
    watch, ac = Watch(tmp_path / "two"), AlertCenter(Store(":memory:"))
    alert = of_rule(ac.ingest("directory_audit", watch.scan(change)), rule_id)
    ac.dismiss([alert.id])
    ac.ingest("directory_audit", watch.scan(later))
    held = ac.get(alert.id)
    assert (held.score, held.severity, held.title) == (whole.score, whole.severity, whole.title), held.factors
    assert held.status == "active"
    assert ac.ingest("directory_audit", watch.scan(later)) == []                     # (read again: nothing new)


ADDRESSES = [f"203.0.113.{n}" for n in (11, 12, 13, 14, 15)]


def test_the_attacker_address_an_alert_names_does_not_depend_on_the_order_entries_were_read(tmp_path, monkeypatch):
    monkeypatch.setattr(da.DirectoryAuditPlugin, "_attacker_addresses",
                        staticmethod(lambda ctx, now: {a: f"attack from {a}" for a in ADDRESSES}))
    given = from_address(entry(1, "Add member to role", minute=5, targets=[role("Reader"), user("ben@contoso.com")]),
                         ELSEWHERE)
    acts = [from_address(entry(10 + n, "Update user", minute=10 + n, targets=[user("ben@contoso.com")]), a)
            for n, a in enumerate(ADDRESSES)]
    oldest_first = of_rule(Watch(tmp_path / "a").scan(given, *acts), "role_assignment")
    newest_first = of_rule(Watch(tmp_path / "b").scan(given, *acts[::-1]), "role_assignment")
    assert newest_first.factors == oldest_first.factors
    assert newest_first.fields["Known attacker address"] == oldest_first.fields["Known attacker address"]
    assert newest_first.fields["Known attacker address"].count("attack from") == da.ATTACKER_KEPT


@pytest.mark.parametrize("damaged", ["not a mapping", {"admin@contoso.com|2026-11-03": ["203.0.113.9"]}],
                         ids=["text", "a day as a list"])
def test_attacker_addresses_kept_in_a_shape_that_cannot_be_read_are_let_go_with_one_warning(
        tmp_path, attacker_address, caplog, damaged):
    watch = Watch(tmp_path)
    watch.state.set("acted_hostile", damaged)
    with caplog.at_level(logging.WARNING, logger="test"):
        for _ in range(2):
            watch.scan(from_address(entry(1, "Add member to role", minute=5,
                                          targets=[role("Reader"), user("ben@contoso.com")]), ELSEWHERE))
    said = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING and "acted_hostile" in r.getMessage()]
    assert len(said) == 1, said
    assert watch.state.get("acted_hostile") == {}


# ------------------------------------------------------ the day's rating as kept: read in whatever shape it is found
DAMAGED = {"none": [], "a reason as text": ["90 points"], "reasons as a mapping": {"points": 90}, "None": None}


@pytest.mark.parametrize("worst", DAMAGED.values(), ids=DAMAGED.keys())
def test_a_kept_rating_that_cannot_be_read_counts_as_none(tmp_path, worst):
    watch = Watch(tmp_path)
    watch.scan(setting(1, "Reader", NOTICE, minute=5))
    kept = watch.state.get("role_settings")
    next(iter(kept.values()))["worst"] = worst
    watch.state.set("role_settings", kept)
    f = settings_alert(watch.scan(setting(2, "Reader", NOTICE, minute=6)))
    assert f.score == sum(p for p, _t in f.factors) == 30, (f.score, f.factors)


def test_a_role_alert_whose_kept_rating_cannot_be_read_still_tells_the_whole_day(tmp_path):
    # the day's rating is let go: the later finding, Medium on its own, would leave the alert's High title as it was -
    # one assignment named while the alert holds two. Each decision is kept with its rating.
    watch, ac = Watch(tmp_path), AlertCenter(Store(":memory:"))
    alert = role_alert(ac.ingest("directory_audit", watch.scan(directory_entry(1, GA, minute=5))))
    kept = watch.state.get("role_given")
    next(iter(kept.values()))["worst"] = ["80 points"]                           # a reason that cannot be read
    watch.state.set("role_given", kept)
    found = role_alert(watch.scan(directory_entry(2, "Reader", sp=SP2, name="svc-other", minute=40)))
    assert found.score == 80 and any(GA in t for _p, t in found.factors)
    ac.ingest("directory_audit", [found])
    held = ac.get(alert.id)
    assert held.title == f"2 admin role assignments by {ADMIN}: {GA}, Reader", held.title


def test_a_settings_alert_whose_kept_rating_cannot_be_read_still_tells_the_whole_day(tmp_path):
    # the changes of the rules quoted are kept with their ratings: the day is rated by them
    watch, ac = Watch(tmp_path), AlertCenter(Store(":memory:"))
    alert = settings_alert(ac.ingest("directory_audit", watch.scan(setting(1, GA, RULES, scope=None, minute=5))))
    assert alert.title == f"PIM role settings changed: {ADMIN} ({GA})" and alert.score == 80
    kept = watch.state.get("role_settings")
    next(iter(kept.values()))["worst"] = {"points": 80}                         # reasons in a shape no build wrote
    watch.state.set("role_settings", kept)
    ac.ingest("directory_audit", watch.scan(setting(2, "Reader", minute=40)))  # a first set-up: Low on its own
    held = ac.get(alert.id)
    assert held.score == 80 and held.title == f"PIM role settings changed: {ADMIN} ({GA} and 1 more role)", held.title
    assert f"settings of 2 roles on {DAY}" in held.summary


# ------------------------------------------------------- kept as long as an entry of the day can still be read
def test_the_second_entry_of_a_decision_read_from_the_backlog_brings_nothing_back(tmp_path):
    # the backlog is read up to BACKLOG_DAYS back: the decisions of a day are known as long as that
    watch, ac = Watch(tmp_path), AlertCenter(Store(":memory:"))
    first = on(directory_entry(1, GA), "2026-11-01", "10:05")
    days_after = [on(directory_entry(10 + n, "Directory Readers", sp=SP2, name="svc-other"), day)
                  for n, day in enumerate(("2026-11-02", "2026-11-03", "2026-11-04"))]
    found = ac.ingest("directory_audit", watch.scan(first, *days_after))
    alert = next(a for a in found if a.key.endswith(local_day("2026-11-01T10:05:00Z")))
    ac.dismiss([alert.id])
    echo = on(pim_entry(2, GA), "2026-11-01", "10:06")                        # PIM's note, read by a later portion
    assert ac.ingest("directory_audit", watch.scan(echo)) == []


def test_what_is_kept_reaches_as_far_back_as_entries_are_read_and_no_further(tmp_path):
    assert da.KEPT_DAYS > da.BACKLOG_DAYS
    newest = date(2026, 11, 20)
    days = [newest - timedelta(days=n) for n in (da.KEPT_DAYS + 1, da.KEPT_DAYS, da.KEPT_DAYS // 2, 1, 0)]
    watch = Watch(tmp_path)
    for n, day in enumerate(days):
        watch.scan(on(directory_entry(n, GA), day.isoformat()), on(setting(100 + n, "Reader", RULES), day.isoformat()))
    for key in ("role_decisions", "role_given", "role_settings"):
        kept = {k.rsplit("|", 1)[1] for k in watch.state.get(key)}
        assert kept == {local_day(f"{d.isoformat()}T10:05:00Z") for d in days[1:]}, key


def test_a_day_kept_far_ahead_is_let_go_and_the_days_kept_stay(tmp_path):
    # as the newest day kept it would stay for good, and every day before it would be let go at every scan
    watch = Watch(tmp_path)
    watch.scan(directory_entry(1, GA, minute=5))
    told, decisions = watch.state.get("role_given"), watch.state.get("role_decisions")
    told[f"{ADMIN}|9999-12-31"] = {"given": {}}
    decisions[f"{ADMIN}|9999-12-31"] = [{**decisions[f"{ADMIN}|{DAY}"][0], "id": "far", "day": "9999-12-31"}]
    watch.state.set("role_given", told)
    watch.state.set("role_decisions", decisions)
    watch.scan(directory_entry(2, "Reader", sp=SP2, name="svc-other", minute=9))
    assert set(watch.state.get("role_given")) == set(watch.state.get("role_decisions")) == {f"{ADMIN}|{DAY}"}
    later = role_alert(watch.scan(directory_entry(3, "Directory Readers", sp=SP2, name="svc-other", minute=20)))
    assert later.title.startswith(f"3 admin role assignments by {ADMIN}"), later.title


# ---------------------------------------------------------------- bounded - and the count says so
def test_a_day_of_more_assignments_than_are_kept_by_name_says_more_than(tmp_path):
    watch = Watch(tmp_path)
    batch = [directory_entry(i, "Directory Readers", sp=f"aaaaaaaa-0000-4000-8000-{i:012d}", name=f"svc{i}",
                             minute=i % 60) for i in range(da.DECISIONS_KEPT + 50)]
    f = role_alert(watch.scan(*batch))
    assert not f.title.startswith(f"{da.DECISIONS_KEPT} admin role assignments"), f.title   # 350 were made
    assert f.title.startswith(f"More than {da.DECISIONS_KEPT} admin role assignments by {ADMIN}: "), f.title
    assert f"made more than {da.DECISIONS_KEPT} role assignments on {DAY}: " in f.summary
    assert len(watch.state.get("role_decisions")[f"{ADMIN}|{DAY}"]) == da.DECISIONS_KEPT
    later = role_alert(watch.scan(directory_entry(900, GA, sp=SP2, minute=59)))           # it stays so that day
    assert later.title.startswith(f"More than {da.DECISIONS_KEPT} admin role assignments")


def test_the_roles_kept_of_a_settings_day_are_bounded_and_the_count_says_more_than(monkeypatch):
    monkeypatch.setattr(da, "SETTING_ROLES_KEPT", 5)
    monkeypatch.setattr(da, "SETTING_ROLES_SHOWN", 2)
    earlier: dict = {}

    def run(*entries):
        return da.role_settings_finding(ADMIN, DAY, [(e, *da.score_audit("role_settings", e, [])) for e in entries],
                                        earlier)

    f = run(*[setting(i, f"Role {i}", minute=5) for i in range(8)], setting(20, "Owner", RULES, minute=6))
    assert len(earlier[f"{ADMIN}|{DAY}"]["roles"]) == 5
    # the first set-ups are let go first: the change of the rules is what the alert is about
    assert f"changed the PIM settings of more than 5 roles on {DAY}: at least 4 set up for the first time, " \
           f"1 with changes to other settings" in f.summary
    # (the change of the rules of a role that can hand out access made it High: the title names that role)
    assert f.title == f"PIM role settings changed: {ADMIN} (Owner on Contoso Production (Azure subscription) and " \
                      f"more than 4 other roles)"
    later = run(setting(30, "Role 30", minute=7))                                          # it stays so that day
    assert "more than 5 roles" in later.summary and "at least 4 set up for the first time" in later.summary
    roles = later.fields["Roles"]                     # (the names kept - the change of the rules, then the latest)
    assert roles == ("Owner on Contoso Production (Azure subscription), Role 30 on Contoso Production (Azure "
                     "subscription), ... (more than 3 more)"), roles


def test_who_got_a_role_is_kept_for_so_many_receivers_of_a_decision(tmp_path):
    watch = Watch(tmp_path)
    many = [user(f"user{i:02d}@contoso.com") for i in range(da.RECEIVERS_KEPT + 5)]
    f = role_alert(watch.scan(entry(1, "Add member to role", minute=5, targets=[role(GA), *many])))
    (decision,) = watch.state.get("role_decisions")[f"{ADMIN}|{DAY}"]
    assert sorted(decision["to"].values()) == [u["userPrincipalName"] for u in many[:da.RECEIVERS_KEPT]]
    assert "user00@contoso.com" in f.title and "user24@contoso.com" not in f.title + f.summary


def test_the_names_of_a_days_activities_are_kept_up_to_twenty(tmp_path):
    names = [f"Add member to role variant {i:02d}" for i in range(25)]
    watch = Watch(tmp_path)
    f = role_alert(watch.scan(*[entry(i, name, minute=i, targets=[role(f"Custom Role {i:02d}"), user("anna@contoso.com")])
                                for i, name in enumerate(names)]))
    assert f.fields["Activities"] == ", ".join(names[:20])
    assert watch.state.get("role_given")[f"{ADMIN}|{DAY}"]["activities"] == names[:20]


# ------------------------------------------------------------- kept by an earlier build, or damaged
def _strip(*keys):
    return lambda kept: {k: [{x: y for x, y in d.items() if x not in keys} for d in v] for k, v in kept.items()}


OLD_DECISIONS = {
    "decisions without said and lasts": _strip("said", "lasts"),
    "decisions without entries": _strip("entries"),
    "decisions without at": _strip("at"),
    "a day's decisions are None": lambda kept: {k: None for k in kept},
    "a decision is text": lambda kept: {k: ["x"] for k in kept},
    "a day under a key without a day": lambda kept: {"x": v for v in kept.values()},
    "all of it a list": lambda kept: list(kept.values()),
}


@pytest.mark.parametrize("case", sorted(OLD_DECISIONS))
def test_decisions_kept_in_another_shape_do_not_stop_the_scan(tmp_path, case):
    watch = Watch(tmp_path)
    first = directory_entry(1, GA, minute=5)
    watch.scan(first)
    watch.state.set("role_decisions", OLD_DECISIONS[case](watch.state.get("role_decisions")))
    assert role_alert(watch.scan(first, pim_entry(2, GA, minute=6)))


OLD_GIVEN = {
    "receivers as a list": {"given": {"m": {"role": GA, "eligible": False, "to": ["anna@contoso.com"]}}},
    "score None": {"given": {}, "score": None},
    "a factor as text": {"given": {}, "score": 90, "factors": ["90 points"]},
    "a day as text": "Global Administrator for anna@contoso.com",
}


@pytest.mark.parametrize("case", sorted(OLD_GIVEN))
def test_what_role_alerts_told_kept_in_another_shape_does_not_stop_the_scan(tmp_path, case):
    watch = Watch(tmp_path)
    watch.state.set("role_given", {f"{ADMIN}|{DAY}": OLD_GIVEN[case]})
    assert role_alert(watch.scan(directory_entry(1, GA, minute=5)))


OLD_SETTINGS = {
    "roles as a list of names": {"roles": ["Reader", "Owner"]},
    "a kind under another name": {"roles": {da._short("reader on contoso production (azure subscription)"): "notices"}},
    "score None": {"score": None},
    "a day as a list of names": ["Reader"],
}


@pytest.mark.parametrize("case", sorted(OLD_SETTINGS))
def test_settings_kept_in_another_shape_do_not_stop_the_scan(tmp_path, case):
    watch = Watch(tmp_path)
    watch.state.set("role_settings", {f"{ADMIN}|{DAY}": OLD_SETTINGS[case]})
    assert settings_alert(watch.scan(setting(1, "Reader", RULES, minute=5)))


@pytest.mark.parametrize("value", ["0001-01-01T00:00:00+01:00", "9999-12-31T23:59:59-01:00", "0001-01-03T00:00:00Z"],
                         ids=["before-the-calendar-in-utc", "after-the-calendar-in-utc", "no-time-an-entry-was-read-at"])
def test_a_kept_time_far_out_of_range_is_let_go_and_does_not_stop_the_scan(tmp_path, value):
    # in UTC the first two are no time at all (an error reading did not catch); the third is one, but taken on as
    # when an alert began it would be an error later, at the edge of the calendar
    watch = Watch(tmp_path)
    decided, changed = directory_entry(1, GA, minute=5), setting(2, "Reader", RULES, minute=5)
    watch.scan(decided, changed)
    decisions, settings = watch.state.get("role_decisions"), watch.state.get("role_settings")
    next(iter(decisions.values()))[0]["at"] = value
    day = next(iter(settings.values()))
    day["first"] = day["quotes"][0]["at"] = value
    watch.state.set("role_decisions", decisions)
    watch.state.set("role_settings", settings)
    found = watch.scan(decided, changed)
    assert role_alert(found) and settings_alert(found).occurred_at.year == 2026
    assert "Approval no longer required" in settings_alert(found).summary     # (the change, read again, is quoted)


@pytest.mark.parametrize("day", ["20261103", "2026-W45-2"])
def test_a_day_kept_under_another_spelling_is_let_go(tmp_path, day):
    # both name 3 November 2026 - not as the keys do: counted apart from the day's, and out of order where the days
    # kept are compared as text
    watch = Watch(tmp_path)
    watch.state.set("role_given", {f"{ADMIN}|{day}": {"given": {}, "own": True}})
    f = role_alert(watch.scan(directory_entry(1, GA, minute=5)))
    assert f.summary == f"Given on {DAY}." and set(watch.state.get("role_given")) == {f"{ADMIN}|{DAY}"}


def test_of_what_was_kept_only_what_cannot_be_read_is_let_go_and_that_is_said_once(tmp_path, caplog):
    watch, ac = Watch(tmp_path), AlertCenter(Store(":memory:"))
    first, other = directory_entry(1, GA, minute=5), directory_entry(2, "Directory Readers", sp=SP2, minute=9)
    alert = role_alert(ac.ingest("directory_audit", watch.scan(first, other)))
    ac.dismiss([alert.id])
    decisions, told = watch.state.get("role_decisions"), watch.state.get("role_given")
    decisions[f"{ADMIN}|{DAY}"].append("not a decision")                      # next to two decisions that are fine
    told[f"{ADMIN}|{DAY}"]["worst"] = None
    watch.state.set("role_decisions", decisions)
    watch.state.set("role_given", told)
    with caplog.at_level(logging.WARNING, logger="test"):
        found = watch.scan(first, pim_entry(3, GA, minute=6))                  # the first decision's second entry
    assert ac.ingest("directory_audit", found) == []                           # the decisions are known all the same
    assert "made 2 role assignments" in role_alert(found).summary              # ... and what the alert told
    said = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert [m for m in said if "role_decisions" in m] and len([m for m in said if "role_decisions" in m]) == 1
    assert len([m for m in said if "role_given" in m]) == 1
    assert "not a decision" not in json.dumps(watch.state.get("role_decisions"))


def test_a_settings_day_kept_in_part_counts_what_can_be_read(tmp_path):
    watch = Watch(tmp_path)
    watch.scan(setting(1, "Reader", RULES, minute=5), setting(2, "Contributor", minute=6))
    kept = watch.state.get("role_settings")
    roles = kept[f"{ADMIN}|{DAY}"]["roles"]
    roles[next(m for m, k in roles.items() if k == da.SETTING_NEW)] = "created"   # a kind this build does not know
    watch.state.set("role_settings", kept)
    f = settings_alert(watch.scan(setting(3, "Owner", NOTICE, minute=7)))
    assert f"settings of 2 roles on {DAY}" in f.summary and "1 with changes to other settings" in f.summary


# ----------------------------------------------------------------- what earlier scans saw of the day is told on
def test_an_own_account_and_the_activities_of_earlier_scans_are_told_on(tmp_path):
    # the second scan no longer reads the first entry: the alert still says that the admin gave a role to their own
    # account that day, and names every activity of the day
    watch = Watch(tmp_path)
    watch.scan(entry(1, "Add member to role", targets=[role("Billing Reader"), user(ADMIN)], minute=5))
    later = entry(2, "Add member to role outside of PIM (permanent)", minute=50,
                  targets=[role("Reports Reader"), user("anna@contoso.com")])
    f = role_alert(watch.scan(later))
    assert "made 2 role assignments" in f.summary and f.summary.endswith(" - among them their own account."), f.summary
    assert f.fields["Activities"] == "Add member to role, Add member to role outside of PIM (permanent)"


def test_an_attacker_address_the_actor_used_in_another_entry_counts_for_the_role_day(tmp_path, attacker_address):
    # PIM's entries often name no address: the same admin changing a user from a known attacker address within the
    # day - an entry no check watches - says where the admin acted from; the day keeps it for the scans after
    ga = entry(1, "Add member to role", minute=50, targets=[role(GA), user("ben@contoso.com")])
    ga["initiatedBy"]["user"].pop("ipAddress", None)
    other = from_address(entry(2, "Update user", minute=40, targets=[user("ben@contoso.com")]), HOSTILE)
    watch = Watch(tmp_path)
    found = of_rule(watch.scan(ga, other), "role_assignment")
    assert found.score == 100 and attacker_lines(found.factors) == 1 and HOSTILE in found.fields["Known attacker address"]
    reader = entry(3, "Add member to role", minute=55, targets=[role("Reader"), user("carl@contoso.com")])
    reader["initiatedBy"]["user"].pop("ipAddress", None)
    later = of_rule(watch.scan(reader), "role_assignment")
    assert later.score == 100 and attacker_lines(later.factors) == 1



# ------------------------------------------------------ an address proven an attacker's after the entry was read
def known_later(monkeypatch):
    """The attacker addresses the sign-in checks know: none until the test adds one."""
    known = {}
    monkeypatch.setattr(da.DirectoryAuditPlugin, "_attacker_addresses", staticmethod(lambda ctx, now: dict(known)))
    return known


@pytest.mark.parametrize("rule_id", ["role_settings", "role_assignment"])
def test_an_address_proven_an_attackers_after_a_scan_read_the_days_entry_from_it_counts_as_in_one_scan(
        tmp_path, monkeypatch, rule_id):
    """DETECTION.md: the +30 counts when the actor acted from a known attacker address on the alert's day, "in any
    entry, whichever scan read it". 10:05 an entry from 203.0.113.9 (a change of a role's rules / a user changed); the
    sign-in checks then prove that address an attacker's; 10:50 a further change from an ordinary address: rated as one
    scan of the day after the proof rates it (85)."""
    known = known_later(monkeypatch)
    if rule_id == "role_settings":
        first = from_address(setting(1, "Reader", RULES, minute=5), HOSTILE)
        later = from_address(setting(2, "Contributor", NOTICE, minute=50), ELSEWHERE)
    else:
        first = from_address(entry(1, "Update user", minute=5, targets=[user("ben@contoso.com")]), HOSTILE)
        later = from_address(entry(2, "Add member to role", minute=50,
                                   targets=[role("Reader"), user("eve@contoso.com")]), ELSEWHERE)
    watch = Watch(tmp_path / "two")
    watch.scan(first)
    known[HOSTILE] = "a password spray on contoso.com"
    two_scans = of_rule(watch.scan(later), rule_id)
    one_scan = of_rule(Watch(tmp_path / "one").scan(first, later), rule_id)
    assert one_scan.score == 55 + da.ATTACKER_ADDRESS_POINTS
    assert two_scans.score == one_scan.score, (two_scans.factors, one_scan.factors)


def test_an_address_proven_an_attackers_after_the_days_last_change_rates_the_day_when_read(tmp_path, monkeypatch):
    # both entries read before the proof: the next scan, which reads none of the day's changes, rates the day so too
    known = known_later(monkeypatch)
    first = from_address(entry(1, "Update user", minute=5, targets=[user("ben@contoso.com")]), HOSTILE)
    given = from_address(entry(2, "Add member to role", minute=50, targets=[role("Reader"), user("eve@contoso.com")]),
                         ELSEWHERE)
    watch = Watch(tmp_path)
    assert role_alert(watch.scan(first, given)).score == 55
    known[HOSTILE] = "a password spray on contoso.com"
    later = from_address(entry(3, "Update user", minute=55, targets=[user("ben@contoso.com")]), ELSEWHERE)
    assert role_alert(watch.scan(later)).score == 55 + da.ATTACKER_ADDRESS_POINTS


def test_an_assignment_from_an_address_proven_an_attackers_later_rates_the_day_at_the_next_scan(tmp_path, monkeypatch):
    known = known_later(monkeypatch)
    first = from_address(entry(1, "Add member to role", minute=5, targets=[role("Reader"), user("ben@contoso.com")]),
                         HOSTILE)
    later = from_address(entry(2, "Add member to role", minute=50, targets=[role("Reader"), user("eve@contoso.com")]),
                         ELSEWHERE)
    watch = Watch(tmp_path / "two")
    assert role_alert(watch.scan(first)).score == 55
    known[HOSTILE] = "a password spray on contoso.com"
    again = role_alert(watch.scan(later))
    whole = role_alert(Watch(tmp_path / "one").scan(first, later))
    assert again.score == whole.score == 55 + da.ATTACKER_ADDRESS_POINTS, (again.factors, whole.factors)


def test_of_the_addresses_an_account_acted_from_on_a_day_the_ten_it_acted_from_last_are_kept(tmp_path, monkeypatch):
    # twelve addresses in a day - the one acted from last sorts after all the others as text (of the first ten in text
    # order it would be none). A later scan reads the two earliest entries late: they do not take the place of later
    # ones. The last address, proven an attacker's after both scans, counts for the day's role alert
    known = known_later(monkeypatch)
    addresses = [f"198.51.100.{n}" for n in range(10, 21)] + ["203.0.113.250"]
    acts = [from_address(entry(n, "Update user", minute=n, targets=[user("ben@contoso.com")]), a)
            for n, a in enumerate(addresses)]
    watch = Watch(tmp_path)
    watch.scan(*acts[2:])
    watch.scan(*acts[:2])                                                  # (read late: older than the ten kept)
    kept = watch.state.get("acted_addresses")[f"{ADMIN}|{DAY}"]
    assert sorted(kept) == sorted(addresses[2:]) and kept["203.0.113.250"] == "2026-11-03T10:11:00+00:00"
    known["203.0.113.250"] = "a password spray on contoso.com"
    given = from_address(entry(40, "Add member to role", minute=50, targets=[role("Reader"), user("eve@contoso.com")]),
                         ELSEWHERE)
    assert role_alert(watch.scan(given)).score == 55 + da.ATTACKER_ADDRESS_POINTS


def test_an_address_acted_from_again_later_in_the_day_is_kept_by_its_latest_entry(tmp_path, monkeypatch):
    known = known_later(monkeypatch)
    first, others = "198.51.100.10", [f"198.51.100.{n}" for n in range(11, 21)]
    watch = Watch(tmp_path)
    watch.scan(from_address(entry(1, "Update user", minute=1, targets=[user("ben@contoso.com")]), first),
               *[from_address(entry(n, "Update user", minute=n, targets=[user("ben@contoso.com")]), a)
                 for n, a in enumerate(others, start=2)],
               from_address(entry(30, "Update user", minute=30, targets=[user("ben@contoso.com")]), first))
    kept = watch.state.get("acted_addresses")[f"{ADMIN}|{DAY}"]
    assert first in kept and "198.51.100.11" not in kept and len(kept) == da.ADDRESSES_KEPT     # (11: the earliest)
    known[first] = "a password spray on contoso.com"
    given = from_address(entry(40, "Add member to role", minute=50, targets=[role("Reader"), user("eve@contoso.com")]),
                         ELSEWHERE)
    assert role_alert(watch.scan(given)).score == 55 + da.ATTACKER_ADDRESS_POINTS


@pytest.mark.parametrize("rule_id", ["role_assignment", "role_settings"])
def test_an_address_proven_an_attackers_later_brings_the_dismissed_alert_back_once_at_a_scan_that_reads_nothing(
        tmp_path, monkeypatch, rule_id):
    # a quiet tenant: after the proof no scan reads an entry - the next one still rates the day (85) and brings its
    # dismissed alert back, once: the scans after it bring nothing
    known = known_later(monkeypatch)
    watch, ac = Watch(tmp_path), AlertCenter(Store(":memory:"))
    change = setting(1, "Reader", RULES, minute=5) if rule_id == "role_settings" else \
        entry(1, "Add member to role", minute=5, targets=[role("Reader"), user("ben@contoso.com")])
    acted = entry(2, "Update user", minute=7, targets=[user("ben@contoso.com")])     # (an entry no check watches)
    (alert,) = [a for a in ac.ingest("directory_audit", watch.scan(from_address(change, ELSEWHERE),
                                                                    from_address(acted, HOSTILE)))
                if a.rule_id == rule_id]
    ac.dismiss([alert.id])
    known[HOSTILE] = "a password spray on contoso.com"
    back = []
    for _ in range(4):
        back.append(alert.id in [a.id for a in ac.ingest("directory_audit", watch.scan())])   # (reads nothing)
        ac.dismiss([alert.id])
    assert back == [True, False, False, False]
    assert alert.score == 55 and ac.get(alert.id).score == 55 + da.ATTACKER_ADDRESS_POINTS


def test_a_scan_that_reads_nothing_looks_for_attacker_addresses_only_for_a_role_day_whose_addresses_are_kept(
        tmp_path, monkeypatch):
    # (what the look costs where no attacker address is known: one read of the known ones - nothing is written,
    # nothing made again; and none at all without such a day)
    looked = []
    monkeypatch.setattr(da.DirectoryAuditPlugin, "_attacker_addresses",
                        staticmethod(lambda ctx, now: looked.append(now) or {}))
    plain = Watch(tmp_path / "plain")
    plain.scan(from_address(entry(1, "Update user", minute=5, targets=[user("ben@contoso.com")]), ELSEWHERE))
    del looked[:]
    plain.scan()
    assert looked == []                                                    # no role day kept: not looked for
    watch = Watch(tmp_path / "role")
    watch.scan(from_address(entry(1, "Add member to role", minute=5, targets=[role("Reader"), user("ben@contoso.com")]),
                            ELSEWHERE))
    kept = {k: watch.state.get(k) for k in ("acted_addresses", "acted_hostile", "role_given", "role_decisions")}
    del looked[:]
    written = []
    real_set = PluginState.set
    monkeypatch.setattr(PluginState, "set", lambda self, key, value: written.append(key) or real_set(self, key, value))
    assert watch.scan() == [] and len(looked) == 1
    assert [k for k in written if k in kept] == [] and {k: watch.state.get(k) for k in kept} == kept


def test_the_look_for_attacker_addresses_at_a_scan_that_reads_nothing_costs_nothing_measurable(tmp_path):
    # the memory at its largest - ACTED_DAYS_KEPT accounts' days of ADDRESSES_KEPT addresses each, as many role days -
    # and the sign-in checks' list of attacker addresses empty: a scan that reads nothing and looks (the role days are
    # those accounts') takes no longer than one that does not look (the role days are other accounts'); best of five
    import time

    from radar.plugins.signin_threats.history import SignInHistory

    day = f"{date.today():%Y-%m-%d}"
    timings = {}
    for actors in ("user", "admin"):
        watch = Watch(tmp_path / actors)
        signins = watch.dir.parent / "signin_threats" / "signins.db"
        signins.parent.mkdir(parents=True, exist_ok=True)
        SignInHistory(signins).close()                                     # (the sign-in checks ran: no address known)
        watch.state.set("acted_addresses", {f"user{n:04d}@contoso.com|{day}": {
            f"198.51.100.{a}": f"{day}T08:00:00+00:00" for a in range(da.ADDRESSES_KEPT)}
            for n in range(da.ACTED_DAYS_KEPT)})
        watch.state.set("role_given", {f"{actors}{n:04d}@contoso.com|{day}": {"worst": [[55, "rated 55"]]}
                                       for n in range(da.ACTED_DAYS_KEPT)})
        best = None
        for _ in range(5):
            began = time.perf_counter()
            assert watch.scan() == []
            best = min(best or 1e9, time.perf_counter() - began)
        timings["looks" if actors == "user" else "does not look"] = best
    assert timings["looks"] - timings["does not look"] < 0.05, timings


def test_a_role_day_made_again_from_memory_names_every_receiver_and_begins_with_its_first_assignment(tmp_path,
                                                                                                      monkeypatch):
    # the alert made again from what was kept (the scan read only an entry from a known attacker address) says what
    # one scan of the whole day says
    monkeypatch.setattr(da.DirectoryAuditPlugin, "_attacker_addresses",
                        staticmethod(lambda ctx, now: {HOSTILE: "a password spray on contoso.com"}))
    given = [from_address(entry(1, "Add member to role", minute=5, targets=[role("Reader"), user("ben@contoso.com")]),
                          ELSEWHERE),
             from_address(entry(2, "Add member to role", minute=20, targets=[role("Reader"), user("eve@contoso.com")]),
                          ELSEWHERE)]
    later = from_address(entry(3, "Update user", minute=50, targets=[user("ben@contoso.com")]), HOSTILE)
    whole = role_alert(Watch(tmp_path / "one").scan(*given, later))
    watch = Watch(tmp_path / "two")
    watch.scan(*given)
    made_again = role_alert(watch.scan(later))
    assert not made_again.evidence                                       # (made from memory: no entry of it read)
    assert made_again.fields["Done to"] == whole.fields["Done to"] == "ben@contoso.com, eve@contoso.com"
    assert made_again.occurred_at == whole.occurred_at
    assert made_again.score == whole.score


@pytest.mark.parametrize("rule_id, kept_as", [("role_settings", "role_settings"), ("role_assignment", "role_given")])
def test_a_day_that_cannot_be_made_again_from_memory_is_let_go_and_said_once(tmp_path, monkeypatch, caplog, rule_id,
                                                                             kept_as):
    # the scan reads an entry from a known attacker address after the day's last change; the day kept cannot be made
    # again (a part of it unusable): it is let go - said in the log, the scan goes on, and it is not tried again
    monkeypatch.setattr(da.DirectoryAuditPlugin, "_attacker_addresses",
                        staticmethod(lambda ctx, now: {HOSTILE: "a password spray on contoso.com"}))
    watch = Watch(tmp_path)
    watch.scan(from_address(setting(1, "Reader", RULES, minute=5), ELSEWHERE) if rule_id == "role_settings" else
               from_address(entry(1, "Add member to role", minute=5, targets=[role("Reader"), user("eve@contoso.com")]),
                            ELSEWHERE))
    name = "role_settings_finding" if rule_id == "role_settings" else "role_day"
    real = getattr(da, name)

    def broken(who, day, items, *rest):
        if not items:                                                   # (made again from memory)
            raise KeyError("a part of the day")
        return real(who, day, items, *rest)

    monkeypatch.setattr(da, name, broken)
    with caplog.at_level(logging.ERROR, logger="test"):
        found = watch.scan(from_address(entry(2, "Update user", minute=50, targets=[user("ben@contoso.com")]), HOSTILE))
    assert not [f for f in found if f.rule_id == rule_id]
    assert [r for r in caplog.records if "cannot be used; it is let go" in r.getMessage()]
    assert f"{ADMIN}|{DAY}" not in (watch.state.get(kept_as) or {})
    caplog.clear()
    with caplog.at_level(logging.ERROR, logger="test"):
        watch.scan(from_address(entry(3, "Update user", minute=55, targets=[user("ben@contoso.com")]), HOSTILE))
    assert not [r for r in caplog.records if "cannot be used" in r.getMessage()]


def test_what_the_role_checks_keep_reaches_eight_days_back_from_the_newest_day():
    today = date.today()
    kept = {f"{ADMIN}|{(today - timedelta(days=n)).isoformat()}": n for n in (0, 7, 8, 9)}
    assert sorted(da._recent(kept).values()) == [0, 7, 8]


# ---------------------------------------------------------------------------------- how many, at the edge
def test_an_alert_names_four_known_attacker_addresses(tmp_path, monkeypatch):
    monkeypatch.setattr(da.DirectoryAuditPlugin, "_attacker_addresses",
                        staticmethod(lambda ctx, now: {a: f"attack from {a}" for a in ADDRESSES}))
    given = from_address(entry(1, "Add member to role", minute=5, targets=[role("Reader"), user("ben@contoso.com")]),
                         ELSEWHERE)
    acts = [from_address(entry(10 + n, "Update user", minute=10 + n, targets=[user("ben@contoso.com")]), a)
            for n, a in enumerate(ADDRESSES)]
    named = of_rule(Watch(tmp_path).scan(given, *acts), "role_assignment").fields["Known attacker address"]
    assert named == "; ".join(f"{a} - attack from {a}" for a in ADDRESSES[:4])


def test_the_addresses_of_2000_accounts_days_are_kept_the_oldest_days_let_go_first_said_once(tmp_path, caplog):
    # 1,999 accounts' days kept (half of them the day before), one more read: 2,000 - all kept, nothing said. Each further
    # account: the oldest day's account whose latest entry is the earliest is let go - said in the log the first time
    assert da.ACTED_DAYS_KEPT == 2000
    before = (date.fromisoformat(DAY) - timedelta(days=1)).isoformat()
    watch = Watch(tmp_path)
    watch.state.set("acted_addresses", {
        f"user{n:04d}@contoso.com|{before if n < 1000 else DAY}": {
            "198.51.100.1": f"{before if n < 1000 else DAY}T{n // 120 + 1:02d}:{n // 2 % 60:02d}:{n % 2 * 30:02d}+00:00"}
        for n in range(1999)})

    def act(i, who):
        return from_address(entry(i, "Update user", who, minute=i, targets=[user("ben@contoso.com")]), ELSEWHERE)

    with caplog.at_level(logging.INFO, logger="test"):
        watch.scan(act(1, "first@contoso.com"))
        kept = watch.state.get("acted_addresses")
        assert len(kept) == 2000 and f"user0000@contoso.com|{before}" in kept
        assert not [r for r in caplog.records if "accounts' days" in r.getMessage()]
        watch.scan(act(2, "second@contoso.com"))
        kept = watch.state.get("acted_addresses")
        assert len(kept) == 2000 and f"user0000@contoso.com|{before}" not in kept and f"second@contoso.com|{DAY}" in kept
        watch.scan(act(3, "third@contoso.com"))
        kept = watch.state.get("acted_addresses")
        assert len(kept) == 2000 and f"user0001@contoso.com|{before}" not in kept and f"user0002@contoso.com|{before}" in kept
    said = [r.getMessage() for r in caplog.records if "accounts' days" in r.getMessage()]
    assert said == ["Of the addresses accounts acted from, the audit watch keeps those of 2,000 accounts' days - of more, "
                    "the oldest days are let go: an address of theirs proven an attacker's later no longer counts for "
                    "their role alerts"]


def test_twenty_receivers_of_a_decision_are_kept(tmp_path):
    watch = Watch(tmp_path)
    many = [user(f"user{i:02d}@contoso.com") for i in range(21)]
    watch.scan(entry(1, "Add member to role", minute=5, targets=[role(GA), *many]))
    (decision,) = watch.state.get("role_decisions")[f"{ADMIN}|{DAY}"]
    assert sorted(decision["to"].values()) == [u["userPrincipalName"] for u in many[:20]]


def test_a_score_is_never_above_100(tmp_path, attacker_address):
    # Global Administrator given to the actor's own account, from a known attacker address: more than 100 points
    f = role_alert(Watch(tmp_path).scan(from_address(entry(1, "Add member to role", minute=5,
                                                           targets=[role(GA), user(ADMIN)]), HOSTILE)))
    assert sum(p for p, _ in f.factors) > 100 and f.score == 100, f.factors
