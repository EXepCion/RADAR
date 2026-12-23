"""A password attack from rotating addresses is one alert of its week - whatever the accounts it tried do later that week.

Tuesday 10:00-12:40: a campaign from rotating addresses guesses at the passwords of two accounts (8 wrong passwords
each from 6 addresses), and gets nowhere: ONE alert, "Password attack from rotating IPs on 2 accounts"
(dpa-campaign|<week>) - in one scan reading it all, and in a scan right after the attack. On Saturday of the same week
the first account signs in from home on its own laptop, as every day: that changes nothing about an attack it only
tried (distributed_attack says the campaign again only for a new wrong password). And a new wrong password of that
account on Saturday judges the week again with every account the week's attack tried - also the other one, whose
wrong passwords lie further back than the window: still the one campaign, no alert of the account by itself.
Example data only."""
from datetime import timedelta

from scan_cuts_signins import CARRIED, PEOPLE, base_world, cut_run, failed_password, local, one_scan, reread_problems
from test_scan_cuts_signins import T, at

A, B = PEOPLE[:2]
SATURDAY = local(2026, 11, 14, 9, 0)


def world(saturday="sign-in"):
    w = base_world(3)
    for k in range(8):
        failed_password(w, at(20 * k), A, f"203.0.113.{180 + k % 6}", os_="Windows10", browser="Chrome 140.0")
        failed_password(w, at(20 * k + 5), B, f"203.0.113.{190 + k % 6}", os_="Windows10", browser="Chrome 140.0")
    if saturday == "sign-in":
        w.signin(SATURDAY, A, ip=A.home_ip, device=A.laptop, managed=True, steps=CARRIED)
    elif saturday == "wrong password":
        failed_password(w, SATURDAY, A, "203.0.113.199", os_="Windows10", browser="Chrome 140.0")
    return w.finish()


def dpa(radar):
    return sorted((k.split("|")[0] + ("|A" if A.user_id in k else ""), a["status"])
                  for k, a in radar.end_state()["alerts"].items() if k.startswith("dpa"))


def campaign(radar):
    [(key, alert)] = [(k, a) for k, a in radar.end_state()["alerts"].items() if k.startswith("dpa-campaign|")]
    return key, alert["severity"], alert["score"], alert["fields"]["Accounts"]


def test_an_ordinary_sign_in_late_in_the_week_makes_no_second_attack_alert(tmp_path):
    one = one_scan(tmp_path / "one", world())
    assert dpa(one) == [("dpa-campaign", "active")]
    cut = cut_run(tmp_path / "cut", world(), [T + timedelta(hours=3)])
    assert dpa(cut) == dpa(one), [x for x in cut.announced() if x[1].startswith("dpa")]


def test_a_new_wrong_password_late_in_the_week_judges_the_week_with_all_its_accounts(tmp_path):
    one = one_scan(tmp_path / "one", world("wrong password"))
    assert dpa(one) == [("dpa-campaign", "active")]
    for n, times in enumerate(([T + timedelta(hours=3)], [T + timedelta(hours=3), SATURDAY - timedelta(hours=1)],
                               [at(65), at(125), T + timedelta(hours=3), SATURDAY + timedelta(minutes=5)])):
        cut = cut_run(tmp_path / f"cut{n}", world("wrong password"), times)
        assert dpa(cut) == dpa(one), (times, [x for x in cut.announced() if x[1].startswith("dpa")])
        assert campaign(cut) == campaign(one), times
        told = [x for x in cut.announced() if x[1].startswith("dpa")]
        assert len(told) == len({(key, level, score) for _at, key, level, score in told}), told   # never the same twice


def test_scans_that_read_it_again_late_in_the_week_change_nothing(tmp_path):
    for saturday in ("sign-in", "wrong password"):
        cut = cut_run(tmp_path / saturday.replace(" ", "-"), world(saturday), [T + timedelta(hours=3)])
        assert reread_problems(cut, SATURDAY + timedelta(minutes=20)) == [], saturday
