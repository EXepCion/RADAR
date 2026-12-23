"""What goes on from a known attacker address is said (hostile_reuse): a session begun by hand that goes on in the
background after the alert that proved the address, and the sign-ins a server makes with the account's token.

Example data only: contoso.com, documentation addresses, documentation AS numbers."""
from datetime import timedelta

import pytest

from conftest import T0, make_signin
from radar.plugins.signin_threats import indicators, rules
from radar.plugins.signin_threats.indicators import Indicator
from radar.plugins.signin_threats.rules import RuleContext
from scan_cuts_signins import AMSTERDAM, BASE, BG, CARRIED, PEOPLE, base_world, cut_run

ANNA = dict(user_id="u1", upn="anna@contoso.com")
BOB = dict(user_id="u2", upn="bob@contoso.com")
X = "203.0.113.150"
THERE = dict(ip=X, asn=64511, country="NG", city="Lagos")
EVIL = dict(**THERE, os="Linux", browser="Firefox 140.0")
BACKGROUND = dict(interactive=False, client_app="Mobile Apps and Desktop clients")


@pytest.fixture
def marked(history):
    history.add([make_signin(-1440 * d, **who, ip="198.51.100.7", asn=64501, country="FI", device_id=dev)
                 for who, dev in ((ANNA, "lap1"), (BOB, "lap2")) for d in range(3, 20)])
    history.add_indicators([Indicator("ip", X, "session_theft", "a stolen session", indicators.HIGH, "u1",
                                      "anna@contoso.com", T0, T0 + timedelta(days=7), "theft", T0)])
    return history


def reuse(history, signins, minutes=200):
    history.add(list(signins))
    return rules.hostile_reuse(RuleContext.build(list(signins), history, {}, T0 + timedelta(minutes=minutes)))


@pytest.mark.parametrize("purged", [False, True])
def test_a_session_begun_by_hand_that_goes_on_in_the_background_is_said(marked, purged):
    marked.add([make_signin(0, **ANNA, **EVIL)] + [make_signin(m, **ANNA, **EVIL, **BACKGROUND) for m in (30, 60, 90)])
    if purged:
        marked.purge(T0 - timedelta(days=30), T0 + timedelta(hours=3))
    [f] = reuse(marked, [])
    assert f.title == "Signed in from a known attacker address: anna@contoso.com"
    assert "1 successful sign-in(s) from it: anna@contoso.com" in [t for _p, t in f.factors]


def test_the_sign_in_that_proved_the_address_is_not_counted_with_a_later_one_by_hand(marked):
    [f] = reuse(marked, [make_signin(0, **ANNA, **EVIL), make_signin(30, **ANNA, **EVIL)])
    assert len(f.evidence) == 1
    assert "1 successful sign-in(s) from it: anna@contoso.com" in [t for _p, t in f.factors]


def test_the_sign_in_that_proved_the_address_alone_is_none(marked):
    assert reuse(marked, [make_signin(0, **ANNA, **EVIL)]) == []


def test_whole_scans_say_that_the_phished_session_goes_on(tmp_path):
    w = base_world(3)
    a, t = PEOPLE[0], BASE + timedelta(hours=1)
    w.signin(t, a, ip=X, place=AMSTERDAM, session="za")
    for k in range(1, 8):
        w.signin(t + timedelta(minutes=40 * k), a, BG, ip=X, place=AMSTERDAM, session="za", steps=CARRIED)
    r = cut_run(tmp_path / "run", w.finish(), [BASE + timedelta(minutes=30 * k) for k in range(1, 16)])
    assert [k for k in r.end_state()["alerts"] if k.startswith("hostile-ip")]


# ============================================================ a server with the account's token
def by_server(minutes):
    return make_signin(minutes, **BOB, **THERE, **BACKGROUND, client_credential="clientSecret")


def test_a_token_a_server_redeems_from_the_address_is_said_and_one_from_before_is_not(marked):
    assert reuse(marked, [by_server(-60)]) == []
    [f] = reuse(marked, [by_server(20)])
    assert f.title == "Signed in from a known attacker address: bob@contoso.com"


def test_limit_a_server_s_sign_in_is_named_only_while_it_is_kept(marked):
    """THE LIMIT, as it stands: the record of activity leaves out what a server does with the account's token (it says
    nothing about the person's devices), and the background sign-in itself is kept 3 hours. Made again later, the alert
    no longer names an account that only a server signed in as; the alert stored stays."""
    marked.add([by_server(20)])
    marked.purge(T0 - timedelta(days=30), T0 + timedelta(hours=3))
    assert reuse(marked, []) == []
