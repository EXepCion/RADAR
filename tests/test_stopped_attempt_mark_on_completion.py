"""A stopped attempt that stands on its own keeps its address an attacker's - also against a later completion.

The right password stopped by MFA from 203.0.113.91 at 10:00, never completed (the attacker): "Correct password used",
and the address is a known attacker address from 10:00 on. At 12:00 a second attempt from there is stopped; at 12:20 a
successful sign-in follows from there (the attacker gets an "Approve"). The success completes the 12:00 attempt - not
the one at 10:00, which was stopped on its own: the address is an attacker's at 12:20 as it was at 10:00 (the person's
own completion is spared only from the mark of attempts it all completes: RuleContext.own_completion, ties.find). Its
New country alert says "Known attacker address" and follows on from the "Correct password used" alert, rated alike -
one scan reading it all, scans every 10 minutes, every split in two, a restart, a scan that reads it again.
Example data only."""
from datetime import timedelta

from scan_cuts_signins import LAGOS, PEOPLE, PUSH, base_world, cut_run, one_scan, reread_problems, single_cuts
from test_scan_cuts_signins import ATTACKER, at

A = PEOPLE[0]
IP = "203.0.113.91"
MARK = "Known attacker address"


def world():
    w = base_world(2)
    # 10:00 (never completed; blocked by Conditional Access after the password) and 12:00 (completed 20 minutes later)
    w.signin(at(0), A, ip=IP, place=LAGOS, code=53003, steps=("Password",),
             failure="Access has been blocked by Conditional Access policies.", **ATTACKER)
    w.signin(at(120), A, ip=IP, place=LAGOS, code=50074, steps=("Password",),
             failure="Strong Authentication is required.", **ATTACKER)
    w.signin(at(140), A, ip=IP, place=LAGOS, steps=PUSH, **ATTACKER)
    return w.finish(after=timedelta(minutes=40))


def country(radar):
    return radar.end_state()["alerts"][f"country|{A.user_id}|NG"]


def marked(alert) -> bool:
    return any(str(t).startswith(MARK) for _p, t in alert["factors"])


def tied(radar) -> list[tuple[str, str]]:
    return [(row[0].split("|")[0], row[1].split("|")[0]) for row in radar.end_state()["ties"]]


def test_an_earlier_uncompleted_attempt_keeps_the_mark_on_the_completion_whatever_the_scans(tmp_path):
    want = country(one_scan(tmp_path / "one", world()))
    assert marked(want), want["factors"]            # one scan: the 10:00 attempt proved it, it counts at 12:20
    got = country(cut_run(tmp_path / "cut", world(), [at(k) for k in range(5, 180, 10)]))
    assert marked(got), got["factors"]
    assert (got["severity"], got["score"]) == (want["severity"], want["score"])


def test_every_split_and_a_restart_rate_the_completion_and_its_tie_as_one_scan(tmp_path):
    """(What may differ: the time the mark says it was proved - 10:00 or 12:00, as the alert that proved it grew - and
    the 12:00 attempt among that alert's sign-ins where a scan judged it before it was completed: the alert said before
    the completion stays, by design since 1.0.16.)"""
    reference = one_scan(tmp_path / "one", world())
    want = country(reference)
    assert ("country", "pwok") in tied(reference)
    # (a split before 10:15 leaves the 10:00 attempt to a scan more than 3 hours after it: that one judges it - below)
    cuts = single_cuts(world()) + [[at(k) for k in range(5, 180, 10)], [at(17), at(125), at(135), at(150)]]
    for n, times in enumerate(cuts):
        radar = cut_run(tmp_path / f"cut{n}", world(), times, restart_before=[1] if n == len(cuts) - 1 else ())
        got = country(radar)
        assert marked(got) and (got["severity"], got["score"]) == (want["severity"], want["score"]), (times, got)
        assert tied(radar) == tied(reference), times


def test_a_scan_that_reads_it_again_changes_nothing(tmp_path):
    radar = cut_run(tmp_path / "cut", world(), [at(k) for k in range(5, 180, 10)])
    assert reread_problems(radar, at(181)) == []


def test_an_attempt_read_before_it_settled_is_judged_by_the_next_scan_more_than_3_hours_later(tmp_path):
    """A scan at 10:00:50 reads the 10:00 attempt and leaves it until settle_minutes are over; the next scan comes
    after 13:00 - more than window_hours (3) later. It judges the attempts that settled after the line the scan before
    kept (SignInHistory.settled_line): "Correct password used", the mark, the New country alert High and tied to it - as
    one scan reading it all, and as scans on time."""
    reference = one_scan(tmp_path / "one", world())
    radar = cut_run(tmp_path / "cut", world(), [at(0) + timedelta(seconds=50)])
    want, got = reference.end_state()["alerts"], radar.end_state()["alerts"]
    assert [k for k in got if k.startswith("pwok|")] == [k for k in want if k.startswith("pwok|")] != []
    assert marked(country(radar)) and (country(radar)["severity"], country(radar)["score"]) == (
        country(reference)["severity"], country(reference)["score"])
    assert country(radar)["severity"] == 3
    assert tied(radar) == tied(reference)


# ------------------------------------------------------------- sign-in by sign-in
def test_own_completion_spares_a_completion_only_from_the_mark_of_attempts_it_all_completes(history):
    """RuleContext.own_completion: the mark was proved by attempts at 10:00 and 12:00 (begun 10:00, proved 12:00), the
    success at 12:20 completes the one at 12:00. The 10:00 attempt was never completed: the mark meets the success. Of
    another account, whose 10:00 attempt was completed at 10:10 by a success of its own: the success at 12:20 is the
    person's completion, spared."""
    from conftest import T0, make_signin
    from radar.plugins.signin_threats import indicators
    from radar.plugins.signin_threats.rules import RuleContext

    def mark(user_id):
        return indicators.Indicator("ip", IP, "password_not_completed", "a sign-in with the right password that MFA "
                                    "stopped", indicators.MEDIUM, user_id, f"{user_id}@contoso.com",
                                    T0 + timedelta(minutes=120), T0 + timedelta(days=7), f"pwok|{user_id}|day", T0)

    rows, last = [], {}
    for user_id in ("u1", "u2"):
        who = dict(user_id=user_id, upn=f"{user_id}@contoso.com", ip=IP, interactive=True)
        rows += [make_signin(0, id=f"{user_id}-10", error_code=53003, **who),
                 make_signin(120, id=f"{user_id}-12", error_code=50074, **who)]
        last[user_id] = make_signin(140, id=f"{user_id}-ok", **who)
        rows.append(last[user_id])
    rows.append(make_signin(10, id="u2-10-done", user_id="u2", upn="u2@contoso.com", ip=IP, interactive=True))
    history.add(rows)
    history.add_indicators([mark("u1"), mark("u2")])
    rc = RuleContext.build([], history, {}, T0 + timedelta(hours=3))
    assert not rc.own_completion(mark("u1"), last["u1"])
    assert rc.own_completion(mark("u2"), last["u2"])


def test_the_tie_spares_the_completion_only_of_attempts_it_all_completes():
    """ties.find: the alert of the stopped attempts holds the address at 10:00 and at 12:00 (the store keeps a key per
    time), the later alert's sign-in from there is at 12:20 - not the completion of the alert (the 10:00 attempt lies
    more than OWN_COMPLETION before it): it follows on. With only the 12:00 attempt it is the completion: no tie."""
    from test_ties import address, alert, tie

    earlier = alert("a", "password_not_completed", "medium", 0)
    later = alert("b", "new_country", "medium", 2 + 20 / 60)
    both = [address(IP, hours=0), address(IP, hours=2)]
    sign_in = [address(IP, hours=2 + 20 / 60)]
    assert tie(later, earlier, sign_in, both) is not None
    assert tie(later, earlier, sign_in, both[1:]) is None
