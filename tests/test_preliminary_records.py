"""A sign-in Entra first lists as a preliminary record (no user name, network or place yet) and completes minutes later
is judged as completed - whichever scan reads which copy: the preliminary record waits for its completion (up to
PRELIMINARY_WAIT), a sign-in judged before it was completed is judged again when the completion fills in its name,
network or place - once. Example data only."""
from datetime import timedelta

from conftest import T0, make_signin
from radar.plugins.signin_threats.history import SignInHistory
from radar.plugins.signin_threats.plugin import PRELIMINARY_WAIT
from scan_cuts_signins import AMSTERDAM, BASE, CARRIED, PEOPLE, PUSH, base_world, compare_cuts, cut_run, one_scan

T = BASE + timedelta(hours=1)   # 10:00 local
A = PEOPLE[0]
WHO = dict(user_id="u1", upn="alice@contoso.com")
PLACE = dict(ip="203.0.113.31", asn=64531, country="NL", city="Amsterdam")
NOWHERE = dict(ip="203.0.113.31", upn="", asn=None, country="", city="")


def alerts(radar):
    return radar.end_state()["alerts"]


def amsterdam_listed_first_as_preliminary(completed_after: float):
    """An hour after a sign-in from home, one from Amsterdam - listed first as Entra's preliminary record (no UPN,
    network or place), completed ``completed_after`` minutes later. Read in one scan: impossible travel, new country,
    AiTM."""
    w = base_world(1)
    w.signin(T, A, ip=A.home_ip, device=A.laptop, managed=True, steps=CARRIED)
    row = w.signin(T + timedelta(minutes=60), A, ip="203.0.113.31", place=AMSTERDAM, steps=PUSH, os_="Linux",
                   browser="Firefox 140.0", upn="", autonomousSystemNumber=0,
                   location={"city": "", "countryOrRegion": "", "geoCoordinates": {}})
    w.relist(row, T + timedelta(minutes=60 + completed_after), userPrincipalName=A.upn,
             autonomousSystemNumber=AMSTERDAM["asn"],
             location={"city": "Amsterdam", "countryOrRegion": "NL",
                       "geoCoordinates": {"latitude": AMSTERDAM["lat"], "longitude": AMSTERDAM["lon"]}})
    return w.finish()


# ------------------------------------------------------------------------------------------- the whole plug-in
def test_a_scan_between_the_preliminary_record_and_its_completion_changes_nothing(tmp_path):
    w = amsterdam_listed_first_as_preliminary(3)
    one = one_scan(tmp_path / "one", w)
    cut = cut_run(tmp_path / "cut", w, [T + timedelta(minutes=61)])
    assert sorted(alerts(cut)) == sorted(alerts(one))
    assert {k.split("|")[0] for k in alerts(one)} >= {"aitm", "country"}


def test_every_scan_cut_while_the_record_is_completed_ends_as_one_scan(tmp_path):
    w = amsterdam_listed_first_as_preliminary(3)
    times = [T + timedelta(minutes=m) for m in (60.9, 61.5, 62, 62.5, 63.6)]
    verdict = compare_cuts(tmp_path, w, [[t] for t in times] + [times])
    assert not verdict.failures, verdict.report()


def test_a_completion_later_than_the_wait_is_still_judged(tmp_path):
    """Completed 50 minutes later (the preliminary record waited 30 and was judged as listed): the completed record is
    judged when it comes - the alerts the one-scan run raises are all there."""
    assert PRELIMINARY_WAIT == timedelta(minutes=30)
    w = amsterdam_listed_first_as_preliminary(50)
    one = one_scan(tmp_path / "one", w)
    cut = cut_run(tmp_path / "cut", w, [T + timedelta(minutes=m) for m in range(61, 111, 10)])
    assert set(alerts(one)) <= set(alerts(cut))


# ------------------------------------------------------------------------------------------- the history
def test_a_preliminary_record_waits_for_its_completion_and_is_judged_once(history):
    prelim = make_signin(0, id="P", user_id="u1", **NOWHERE)
    assert [x.id for x in history.add([prelim], unjudged=True)] == ["P"]       # stored (and returned) as new ...
    assert history.pending() == ([], [])                                      # ... not judged as it is
    history.add([prelim], unjudged=True)                                      # read again as it was: still waits
    assert history.pending() == ([], [])
    history.add([make_signin(0, id="P", **WHO, **PLACE)], unjudged=True)      # completed
    keys, new = history.pending()
    assert [(x.id, x.upn, x.country) for x in new] == [("P", "alice@contoso.com", "NL")]
    history.judged(keys)
    history.add([make_signin(0, id="P", **WHO, **PLACE)], unjudged=True)      # the completed copy read again
    assert history.pending() == ([], [])


def test_a_preliminary_record_not_completed_in_time_is_judged_as_listed(history):
    history.add([make_signin(0, id="P", user_id="u1", **NOWHERE)], unjudged=True)
    assert history.release_held(T0) == 0 and history.pending() == ([], [])    # (not before it happened)
    assert history.release_held(T0 + timedelta(minutes=1)) == 1
    keys, new = history.pending()
    assert [(x.id, x.upn) for x in new] == [("P", "")]
    history.judged(keys)
    assert history.release_held(T0 + timedelta(hours=1)) == 0                 # once


def test_a_sign_in_judged_before_its_completion_is_judged_again_when_completed_once(history):
    history.add([make_signin(0, id="P", user_id="u1", **NOWHERE)], unjudged=True)
    history.release_held(T0 + timedelta(minutes=31))
    history.judged(history.pending()[0])
    history.add([make_signin(0, id="P", **WHO, **PLACE)], unjudged=True)      # completed: name, network, place
    keys, new = history.pending()
    assert [(x.id, x.upn, x.asn) for x in new] == [("P", "alice@contoso.com", 64531)]
    history.judged(keys)
    history.add([make_signin(0, id="P", **WHO, **PLACE)], unjudged=True)
    assert history.pending() == ([], [])


def test_a_record_with_a_name_is_judged_at_once_and_again_when_its_network_and_place_come(history):
    first = make_signin(0, id="N", **WHO, ip="203.0.113.31", asn=None, country="", city="")
    history.add([first], unjudged=True)
    keys, new = history.pending()
    assert [x.id for x in new] == ["N"]                                       # a name: judged as it is
    history.judged(keys)
    history.add([make_signin(0, id="N", **WHO, **PLACE)], unjudged=True)
    assert [x.country for x in history.pending()[1]] == ["NL"]


def test_a_result_that_changes_alone_has_the_sign_in_not_judged_again(history):
    """(as before 1.0.16: the rule for a password stopped by MFA waits for the final result - see
    test_distributed_attack: the final record replaces the preliminary one)"""
    history.add([make_signin(0, id="R", **WHO, **PLACE, error_code=50097)], unjudged=True)
    history.judged(history.pending()[0])
    history.add([make_signin(0, id="R", **WHO, **PLACE, error_code=50074)], unjudged=True)
    assert history.pending() == ([], []) and history.get("R").error_code == 50074


def test_a_preliminary_record_of_the_baseline_is_not_judged_when_completed(history):
    prelim = make_signin(0, id="B", user_id="u1", **NOWHERE)
    history.add([prelim])                                                     # (the baseline: never judged)
    history.add([make_signin(0, id="B", **WHO, **PLACE)], unjudged=True, since=T0 + timedelta(minutes=1))
    assert history.pending() == ([], []) and history.release_held(T0 + timedelta(days=1)) == 0


def test_what_waits_for_its_completion_is_kept_as_what_waits_to_be_judged(history):
    """(background sign-ins are kept for a shorter time than the history's own limit - what waits stays)"""
    history.add([make_signin(0, id="P", user_id="u1", **NOWHERE, interactive=False)], unjudged=True)
    history.purge(T0 - timedelta(days=1), T0 + timedelta(hours=1))
    assert history.get("P") is not None
    assert history.release_held(T0 + timedelta(minutes=31)) == 1


def test_a_history_written_before_the_wait_existed_loads_and_judges_a_completion(tmp_path):
    path = tmp_path / "signins.db"
    h = SignInHistory(path)
    h.add([make_signin(0, id="P", user_id="u1", **NOWHERE)])
    h._conn.execute("DROP TABLE held")                                        # (1.0.15 had no such table)
    h._conn.commit()
    h.close()
    h = SignInHistory(path)
    try:
        assert h.pending() == ([], []) and h.release_held(T0 + timedelta(days=1)) == 0
        h.add([make_signin(0, id="P", **WHO, **PLACE)], unjudged=True)        # judged in 1.0.15, completed now
        assert [x.upn for x in h.pending()[1]] == ["alice@contoso.com"]
    finally:
        h.close()
