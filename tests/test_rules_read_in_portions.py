"""What the sign-in rules find does not depend on how the same sign-ins fall across scans: read once by ONE scan at the
end, or by two scans (a scan in between), the alerts are the same - a rule judges an episode by its events as the
history holds them whenever one that changes its verdict is read, and waits where an alert said too early would stay.
The harness is tests/scan_cuts_signins.py (the real plug-in against a fake Graph, a real alert store; the same
scenarios are cut every way in tests/test_scan_cuts_signins.py). Example data only."""
from datetime import datetime, timedelta

from radar.alerts import MERGED_KEY_FIELD
from scan_cuts_signins import (AMSTERDAM, BASE, LAGOS, MONTREAL, PASSWORD_ONLY, PEOPLE, PUSH, SAO_PAULO, base_world,
                               cut_run, differences, failed_password, one_scan, pim)

T = BASE + timedelta(hours=1)   # 10:00 local
A = PEOPLE[0]


def alerts(radar):
    return radar.end_state()["alerts"]


def both(tmp_path, world, *scans):
    """(the one-scan run, the run with a scan at each of ``scans`` in between)."""
    world.finish()
    return one_scan(tmp_path / "one", world), cut_run(tmp_path / "cut", world, list(scans))


def rated(radar):
    return {k: (a["severity"], a["score"]) for k, a in alerts(radar).items()}


def at(minutes: float) -> datetime:
    """A moment ``minutes`` after 10:00 local (the scan in between)."""
    return T + timedelta(minutes=minutes)


def failures(w, when, who, ip, n=1, step=2.0, **kw):
    for k in range(n):
        failed_password(w, when + timedelta(minutes=step * k), who, ip, **kw)


def mfa_denials(w, when, who, ip, n=3, step=3, **kw):
    for k in range(n):
        w.signin(when + timedelta(minutes=step * k), who, ip=ip, place=kw.get("place", MONTREAL), code=500121,
                 steps=("Password",), failed_step="Mobile app notification", os_="Linux", browser="Firefox 140.0",
                 session=kw.get("session", "fat"))


def spray_then_success(w):
    for k in range(5):
        failed_password(w, at(2 * k), PEOPLE[k], "203.0.113.80", browser="Python Requests 2.31")
    w.signin(at(8 + 20), A, ip="203.0.113.80", place=AMSTERDAM, steps=PASSWORD_ONLY)


# ------------------------------------------------------------------- what follows an attack: a success, a completion
def test_a_brute_force_that_succeeds_55_minutes_later_is_found_however_the_scans_fall(tmp_path):
    """Ten wrong passwords on one account, the right one from the same address 55 minutes after the last: "Brute force
    succeeded" High 85 - also with a scan between the last failure and the success (the success is judged with the
    failures of its day, not only with the hour before it)."""
    w = base_world(1)
    failures(w, T, A, "203.0.113.90", n=10)
    w.signin(at(18 + 55), A, ip="203.0.113.90", place=AMSTERDAM, steps=PUSH)
    one, cut = both(tmp_path, w, at(18.9))
    assert sorted(alerts(cut)) == sorted(alerts(one))


def test_a_password_spray_that_got_in_is_rated_so_when_the_success_comes_with_a_later_scan(tmp_path):
    """A spray on five accounts, then one of them signs in from the spraying address 20 minutes later: the spray alert
    High 90 (a success from the address), also when a scan read the spray before the success."""
    w = base_world(5)
    spray_then_success(w)
    one, cut = both(tmp_path, w, at(8.9))
    key = "spray|203.0.113.80|2026-11-10"
    assert rated(cut)[key] == rated(one)[key]


def test_no_slow_spray_where_a_later_scan_reads_the_wrong_password_put_right(tmp_path):
    """The same spray: the success 20 minutes later "puts right" user01's wrong password and no slow spray is found -
    also with a scan before the success (a wrong password counts once it can no longer be put right)."""
    w = base_world(5)
    spray_then_success(w)
    one, cut = both(tmp_path, w, at(8.9))
    assert [k for k in alerts(cut) if k.startswith("slowspray")] == [k for k in alerts(one) if k.startswith("slowspray")]


def test_mfa_fatigue_completed_afterwards_says_so_when_a_later_scan_reads_the_completion(tmp_path):
    """Three denied MFA prompts, then the sign-in completed from the same address 20 minutes later: MFA fatigue 100
    with "The sign-in was then completed" - also with a scan between (the completion is judged again with the
    denials)."""
    w = base_world(1)
    mfa_denials(w, T, A, "203.0.113.21")
    w.signin(at(26), A, ip="203.0.113.21", place=MONTREAL, os_="Linux", browser="Firefox 140.0", session="fat")
    one, cut = both(tmp_path, w, at(6.9))
    assert rated(cut)[f"mfa-fatigue|{A.user_id}|2026-11-10"] == rated(one)[f"mfa-fatigue|{A.user_id}|2026-11-10"]


def test_a_rotating_address_attack_that_got_in_is_raised_when_a_later_scan_reads_the_success(tmp_path):
    """Eight wrong passwords on one account from six addresses, then a success from a seventh on the same network:
    "Password attack with possible break-in" High 70 - also with a scan before the success (not Low 30 "Password
    attack from rotating IPs" kept)."""
    w = base_world(1)
    for k in range(8):
        failed_password(w, at(20 * k), A, f"203.0.113.{180 + k % 6}", os_="Windows10", browser="Chrome 140.0")
    w.signin(at(160), A, ip="203.0.113.199", place=AMSTERDAM, steps=PUSH)
    one, cut = both(tmp_path, w, at(140.9))
    assert rated(cut) == rated(one)


# ------------------------------------------------------------------- a day's alert: the whole day, whichever scan read it
def test_two_sprays_on_one_day_are_named_as_episodes_when_a_scan_read_the_first(tmp_path):
    """Two sprays from one address 90 minutes apart (five accounts each): the day's alert names both under "Separate
    episodes", also with a scan between them."""
    w = base_world(5)
    for start in (0, 90):
        for k in range(5):
            failed_password(w, at(start + 2 * k), PEOPLE[k], "203.0.113.80", browser="Python Requests 2.31")
    one, cut = both(tmp_path, w, at(8.9))
    key = "spray|203.0.113.80|2026-11-10"
    assert alerts(cut)[key]["fields"] == alerts(one)[key]["fields"]


def test_a_days_alert_counts_what_earlier_scans_read_that_day(tmp_path):
    """Two IMAP sign-ins of one account 20 minutes apart: "2 successful sign-ins ... from 203.0.113.51, 203.0.113.52"
    - also with a scan between (not the last portion's "1 successful sign-in")."""
    w = base_world(1)
    for m, ip in ((0, "203.0.113.51"), (20, "203.0.113.52")):
        w.signin(at(m), A, ip=ip, place=LAGOS, steps=PASSWORD_ONLY, client="IMAP4", browser="", user_agent="")
    one, cut = both(tmp_path, w, at(0.9))
    key = f"legacy|{A.user_id}|IMAP4|2026-11-10"
    assert alerts(cut)[key]["summary"] == alerts(one)[key]["summary"]


def test_a_new_shared_address_is_rated_by_all_its_sign_ins(tmp_path):
    """Two accounts sign in from one new address 30 minutes apart: High 75 ("Network never seen in the tenant", judged
    on the first sign-in) - also with a scan between (not Medium 65 from the second sign-in alone)."""
    w = base_world(2)
    for k in range(2):
        w.signin(at(30 * k), PEOPLE[k], ip="203.0.113.111", place=MONTREAL, steps=PUSH, browser="Chrome 140.0")
    one, cut = both(tmp_path, w, at(0.9))
    key = "sharedip|203.0.113.111|2026-11-10"
    assert rated(cut)[key] == rated(one)[key]


# ------------------------------------------------------------------- what waits for what can still come
def test_one_reminder_where_the_person_signs_in_by_hand_there_within_the_hour(tmp_path):
    """Three background sign-ins from Brazil, a sign-in by hand from there 30 minutes later: one reminder (new
    country), also with a scan before the sign-in by hand - that scan tells the background alert (it does not wait for
    the hour), and the New country alert takes its place when the sign-in by hand is read (merged into it)."""
    w = base_world(1)
    for k in range(3):
        w.signin(at(5 * k), A, "nonInteractiveUser", ip="203.0.113.41", place=SAO_PAULO, device=A.phone,
                 os_="Android 14", browser="", app="Microsoft Outlook", client="Mobile Apps and Desktop clients", late=3)
    w.signin(at(30), A, ip="203.0.113.41", place=SAO_PAULO, steps=PUSH, os_="Android 14", browser="Chrome Mobile 140.0")
    one, cut = both(tmp_path, w, at(3.3))
    assert [k for k in alerts(one) if k.startswith("country")] == [f"country|{A.user_id}|BR"]
    assert alerts(cut)[f"country-bg|{A.user_id}|BR"]["fields"][MERGED_KEY_FIELD] == f"country|{A.user_id}|BR"
    assert differences(one.end_state(), cut.end_state(), merged_ok=True) == []


def test_a_role_activation_whose_sign_in_comes_late_has_one_alert(tmp_path):
    """An admin role activated from a foreign address whose sign-in is listed 40 minutes late: one alert "Admin role
    activated from unfamiliar surroundings" - also with a scan before the sign-in is listed (no record "its sign-in is
    not in the log yet" beside it)."""
    w = base_world(2)
    pim(w, T, PEOPLE[1], ip="203.0.113.161")
    w.signin(at(-5), PEOPLE[1], ip="203.0.113.161", place=LAGOS, steps=PUSH, os_="Linux", browser="Firefox 140.0",
             late=40)
    one, cut = both(tmp_path, w, at(2.3))
    assert sorted(alerts(cut)) == sorted(alerts(one))


def test_a_role_activation_holds_its_sign_in_once_and_a_reread_changes_nothing(tmp_path):
    """An admin role activated from a foreign address (its sign-in on time): the scan that finds it stores the
    activation's sign-in once in the alert's evidence, and a later scan that reads nothing new leaves it as it is."""
    w = base_world(2)
    pim(w, T, PEOPLE[1], ip="203.0.113.161")
    w.signin(at(-5), PEOPLE[1], ip="203.0.113.161", place=LAGOS, steps=PUSH, os_="Linux", browser="Firefox 140.0")
    one = one_scan(tmp_path / "one", w)
    key = f"roleact-foreign|{PEOPLE[1].user_id}|2026-11-10"
    before = alerts(one)[key]["evidence"]
    one.scan(w.end + timedelta(minutes=2))
    after = alerts(one)[key]["evidence"]
    assert after == before, ([e[:90] for e in before], [e[:90] for e in after])
