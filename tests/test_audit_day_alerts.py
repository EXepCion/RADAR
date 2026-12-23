"""An admin's day (week) under one of the watched rules is one alert that says the whole day, however the scans fell:
every change of it, and a known attacker address its maker used that day (watch_days, acted_hostile). Each runs the
same entries once read by scans that cut them and once by one scan at the end (scan_cuts_audit). Example data only
(contoso.com, documentation addresses, example GUIDs)."""
from datetime import timedelta

from scan_cuts_audit import World, at_times, local, make, one_scan, run, user
from test_scan_cuts_audit import EVIL, OFFICE, ca_change

DAY = (2026, 11, 3)          # a Tuesday (ISO week 45)
UNWATCHED = "Update user"    # a change no rule watches: it moves the bookmark on


def unwatched(i, at):
    return make(i, UNWATCHED, at=at, who="helpdesk@contoso.com", category="UserManagement",
                targets=[user(f"user{i}@contoso.com")])


def alert(result, key):
    return result.end["alerts"][key]


def test_a_days_alert_of_an_admins_changes_names_every_change_of_the_day(tmp_path):
    # The user sees: "admin@contoso.com made 1 change on 2026-11-03: Delete conditional access policy", Activities:
    # "Delete conditional access policy" - the Update of "Require MFA" at 10:00 is gone from the text (its row is still
    # in the evidence), because the last scan that read the day only read the 11:50 delete. Read by one scan: "made 2
    # changes", both activities. The same for every day or week alert of an admin's changes (app credentials and
    # owners, named locations, authentication methods, tenant changes, elevate access, secrets read).
    t = local(*DAY, 10, 0)
    world = World([ca_change(1, t), unwatched(3, t + timedelta(minutes=95)),
                   ca_change(2, t + timedelta(minutes=110), "Block legacy", "Delete conditional access policy")])
    scans = at_times(world, t + timedelta(minutes=5), t + timedelta(minutes=100), t + timedelta(minutes=115))
    key = "diraudit|conditional_access|admin@contoso.com|2026-11-03"
    one = run(world, one_scan(world, scans[-1]), tmp_path / "one")
    cut = run(world, scans, tmp_path / "cut")
    assert alert(one, key)["fields"]["Activities"] == "Delete conditional access policy, Update conditional access policy"
    assert alert(cut, key)["fields"]["Activities"] == alert(one, key)["fields"]["Activities"]
    assert alert(cut, key)["summary"] == alert(one, key)["summary"]




def test_a_change_is_marked_by_the_attacker_address_its_maker_used_that_day_whichever_scan_read_it(tmp_path):
    # The user sees: "Conditional Access policy changed" stays Medium (55) - although its maker used 203.0.113.66, an
    # address the sign-in checks proved an attacker's at 09:00, two and a half hours later that day. Read by one scan
    # the alert is High (85, "Made from a known attacker address"). Only role alerts look at the day's other entries.
    t = local(*DAY, 10, 0)
    world = World([ca_change(1, t, ip=OFFICE), unwatched(3, t + timedelta(minutes=95)),
                   make(4, "Update user", at=t + timedelta(minutes=150), ip=EVIL, category="UserManagement",
                        targets=[user("bob@contoso.com")])],
                  hostile=[(EVIL, local(*DAY, 9, 0), "a stolen session")])
    scans = at_times(world, t + timedelta(minutes=5), t + timedelta(minutes=100), t + timedelta(minutes=155))
    key = "diraudit|conditional_access|admin@contoso.com|2026-11-03"
    one = run(world, one_scan(world, scans[-1]), tmp_path / "one")
    cut = run(world, scans, tmp_path / "cut")
    assert alert(one, key)["score"] == 85
    assert alert(cut, key)["score"] == 85
