"""A sign-in from an address in ``ignore_ips`` is no side of a session: neither the replay nor the theft of one.

``ignore_users`` / ``ignore_ips`` exclude completely (docs/DETECTION.md). The checks that go through every sign-in of a
session with something new (RuleContext.session_signins: aitm_replay, session_theft) see the session without what those
exclude. Here: the person's fresh MFA at home at 10:00, the session used from an ignored address (Montreal, another
network) at 10:05, and the person's laptop at home carrying on at 10:30 - no "Session replayed from another network
after MFA" about the ignored address, one scan reading it all or scans in between. And a session carried abroad to an
ignored address raises no "session used from another country" alert, which it does from any other address.
Example data only."""
from datetime import timedelta

from scan_cuts_signins import BG, CARRIED, MONTREAL, PEOPLE, PUSH, base_world, cut_run, one_scan, reread_problems
from test_scan_cuts_signins import at, theft

A = PEOPLE[0]
IGNORED = "203.0.113.250"


def world():
    w = base_world(2)
    w.settings = {"ignore_ips": [IGNORED]}
    w.signin(at(0), A, ip=A.home_ip, device=A.laptop, managed=True, steps=PUSH, session="S1")
    w.signin(at(5), A, BG, ip=IGNORED, place=MONTREAL, steps=CARRIED, session="S1", os_="", browser="")
    w.signin(at(30), A, BG, ip=A.home_ip, device=A.laptop, managed=True, steps=CARRIED, session="S1")
    return w.finish(after=timedelta(minutes=10))


def replays(radar) -> dict[str, str]:
    alerts = radar.end_state()["alerts"]
    return {k: a["fields"].get("Replayed from", "") for k, a in alerts.items() if k.startswith("replay|")}


def test_a_sign_in_from_an_ignored_address_is_never_the_replay(tmp_path):
    about = replays(one_scan(tmp_path / "one", world()))
    assert not any(IGNORED in v for v in about.values()), about


def test_nor_when_scans_fall_between_the_session_s_sign_ins_or_read_it_again(tmp_path):
    for n, times in enumerate(([at(6)], [at(1), at(6), at(31)], [at(31)])):
        radar = cut_run(tmp_path / f"cut{n}", world(), times)
        assert not any(IGNORED in v for v in replays(radar).values()), (times, replays(radar))
        assert reread_problems(radar, at(45)) == []


def test_a_session_carried_to_an_ignored_address_is_no_theft(tmp_path):
    carried = "203.0.113.81"  # (theft: the session of 10:00 used from Sao Paulo at 10:25)
    plain = one_scan(tmp_path / "plain", theft().finish()).end_state()["alerts"]
    assert any(k.startswith("session|") for k in plain)
    w = theft()
    w.settings = {"ignore_ips": [carried]}
    for name, radar in (("one", one_scan(tmp_path / "one", w.finish())),
                        ("cut", cut_run(tmp_path / "cut", w.finish(), [at(26)]))):
        alerts = radar.end_state()["alerts"]
        assert not any(k.startswith("session|") for k in alerts), (name, list(alerts))
